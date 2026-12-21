"""Offline descriptions of initial client messages, separate from scoring."""

from collections import Counter, defaultdict

from ._protocol_connections import Parser, Sample, first_message
from .protocol_types import Group, Header, Part, Policy, Signal, select_window


def _parse_header(data: bytes) -> Header | None:
    from ._protocol_http import parse_http
    from ._protocol_tls import parse_tls

    return parse_tls(data) if data.startswith(b"\x16") else parse_http(data)


def _twice_median(sizes: list[int]) -> int:
    ordered = sorted(sizes)
    n = len(ordered)
    return ordered[(n - 1) // 2] + ordered[n // 2]


def _joint_hits(
    samples: list[Sample], shape: tuple[object, ...], clients: list[int], reverse: list[int]
) -> int:
    if not reverse:
        return 0
    # Exact inclusive 20% bands, also for half-byte medians of even populations.
    client_mid = _twice_median(clients)
    reverse_mid = _twice_median(reverse)
    return sum(
        s.header.shape == shape
        and s.reverse_bytes is not None
        and 5 * abs(2 * s.header.consumed - client_mid) <= client_mid
        and 5 * abs(2 * s.reverse_bytes - reverse_mid) <= reverse_mid
        for s in samples
    )


def _support(count: int, paired: int, joint: int) -> tuple[bool | None, tuple[str, ...]]:
    warnings: list[str] = []
    supported: bool | None = None
    if count < 5:
        warnings.append("INSUFFICIENT_SAMPLES")
    elif 5 * joint >= 4 * count:
        # A joint hit necessarily has both the modal shape and a timely reverse.
        supported = True
    elif paired == count:
        supported = False
    if paired < count:
        warnings.append("RESPONSE_UNAVAILABLE")
    return supported, tuple(warnings)


def _signal(group: list[Sample]) -> Signal:
    group.sort(key=lambda s: (s.at_us, s.ordinal))
    samples = group[select_window([s.at_us for s in group])]
    clients = [s.header.consumed for s in samples]
    reverse = [s.reverse_bytes for s in samples if s.reverse_bytes is not None]
    lags = [s.lag_us for s in samples if s.lag_us is not None]
    shape, hits = Counter(s.header.shape for s in samples).most_common(1)[0]
    joint = _joint_hits(samples, shape, clients, reverse)
    supported, warnings = _support(len(samples), len(reverse), joint)
    metrics = (
        ("alpn_samples", sum(s.header.alpn for s in samples)),
        ("h2_offers", sum(s.header.h2 for s in samples)),
        ("joint_hits", joint),
        ("max_client_bytes", max(clients)),
        ("max_lag_us", max(lags, default=None)),
        ("max_reverse_bytes", max(reverse, default=None)),
        ("min_client_bytes", min(clients)),
        ("min_lag_us", min(lags, default=None)),
        ("min_reverse_bytes", min(reverse, default=None)),
        ("reverse_samples", len(reverse)),
        ("shape_hits", hits),
        ("total_samples", len(group)),
        ("ua_samples", sum(s.header.ua for s in samples)),
    )
    return Signal(
        samples[0].header.protocol,
        tuple(s.ordinal for s in samples),
        len(samples),
        samples[-1].at_us - samples[0].at_us,
        supported,
        metrics,
        warnings,
    )


def analyze_tcp(
    parts: tuple[Part, ...], policy: Policy, *, _parse: Parser = _parse_header
) -> Group:
    """Summarize a prequalified, bounded, capture-ordered service scope."""
    connections: dict[int, list[Part]] = defaultdict(list)
    for part in parts:
        connections[part.client].append(part)

    groups: dict[tuple[str, str], list[Sample]] = defaultdict(list)
    warnings: set[str] = set()
    excluded = unavailable = 0
    for connection in connections.values():
        sample, issue = first_message(connection, _parse)
        if sample is not None:
            header = sample.header
            if header.ech:
                issue = "TLS_ECH"
            elif not header.name:
                issue = "NAME_UNAVAILABLE"
            elif policy.excluded_name(header.name):
                excluded += 1
                continue
            elif header.protocol == "TLS" and policy.tls_incomparable:
                issue = "TLS_POLICY_INCOMPARABLE"
            else:
                groups[header.protocol, header.name].append(sample)
        if issue:
            warnings.add(issue)
            unavailable += 1

    signals = sorted((_signal(g) for g in groups.values()), key=lambda s: s.ordinals[0])
    return Group(tuple(signals), tuple(sorted(warnings)), excluded, unavailable)
