"""Passive DNS observations for a single admitted host / resolver UDP service."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from math import fsum, log2

from ._dns_message import AAAA, NXDOMAIN, TXT, A, Message, parse_message, service_parent
from .protocol_types import Group, Part, Policy, Signal, select_window

type _Identity = tuple[int, int, str, int]
type _Event = tuple[Part, Message]
type _Transactions = dict[_Identity, list[_Event]]
type _Metrics = dict[str, int | None]


@dataclass(frozen=True, slots=True, repr=False)
class _Reply:
    message: Message
    lag_us: int
    size: int


@dataclass(frozen=True, slots=True, repr=False)
class _Sample:
    ordinal: int
    at_us: int
    label: str
    kind: int
    reply: _Reply | None


def _entropy(label: str) -> float:
    size = len(label)
    return fsum((n / size) * log2(size / n) for n in Counter(label).values())


def _questions(window: list[_Sample]) -> tuple[_Metrics, int]:
    labels = [s.label for s in window]
    entropies = [_entropy(label) for label in labels]
    diverse = sum(
        len(label) >= 24 and bits >= 3.5 for label, bits in zip(labels, entropies, strict=True)
    )
    distinct = len(set(labels))
    metrics: _Metrics = {
        "distinct_labels": distinct,
        "long_diverse": diverse,
        "min_label_bytes": min(map(len, labels)),
        "max_label_bytes": max(map(len, labels)),
        "min_entropy_millibits": round(min(entropies) * 1000),
        "max_entropy_millibits": round(max(entropies) * 1000),
        "a_queries": sum(s.kind == A for s in window),
        "aaaa_queries": sum(s.kind == AAAA for s in window),
        "txt_queries": sum(s.kind == TXT for s in window),
    }
    return metrics, min(distinct, diverse)


def _responses(replies: list[_Reply]) -> tuple[_Metrics, int]:
    nxdomain = sum(r.message.rcode == NXDOMAIN for r in replies)
    txt = [r.message.txt_bytes for r in replies if r.message.txt_bytes is not None]
    txt_replies = sum(size > 0 for size in txt)
    ttls = [ttl for r in replies for ttl in r.message.ttls]
    lags = [r.lag_us for r in replies]
    metrics: _Metrics = {
        "paired": len(replies),
        "nxdomain": nxdomain if replies else None,
        "noerror": len(replies) - nxdomain if replies else None,
        "txt_replies": txt_replies if replies else None,
        "txt_bytes": sum(txt) if txt else None,
        "response_bytes": sum(r.size for r in replies) if replies else None,
        "min_ttl": min(ttls, default=None),
        "max_ttl": max(ttls, default=None),
        "min_lag_us": min(lags, default=None),
        "max_lag_us": max(lags, default=None),
    }
    return metrics, max(txt_replies, nxdomain)


def _signal(samples: list[_Sample], *, trusted: bool, incomplete: bool) -> Signal:
    samples.sort(key=lambda s: (s.at_us, s.ordinal))
    window = samples[select_window([s.at_us for s in samples])]
    count = len(window)
    replies = [s.reply for s in window if s.reply is not None]
    metrics, query_hits = _questions(window)
    responses, response_hits = _responses(replies)
    metrics.update(responses)
    metrics["total_samples"] = len(samples)
    warnings = []
    if incomplete:
        warnings.append("DNS_INCOMPLETE")
    if count < 5:
        warnings.append("INSUFFICIENT_SAMPLES")
    if len(replies) != count:
        warnings.append("RESPONSE_UNAVAILABLE")
    supported = None if warnings else min(query_hits, response_hits) * 5 >= 4 * count
    if trusted:
        warnings.append("TRUSTED_RESOLVER")
    return Signal(
        "DNS",
        tuple(s.ordinal for s in window),
        count,
        window[-1].at_us - window[0].at_us,
        supported,
        tuple(sorted(metrics.items())),
        tuple(warnings),
    )


def _match(queries: list[Part], replies: list[_Event], warnings: set[str]) -> _Reply | None:
    if not queries:
        warnings.add("QUESTION_UNAVAILABLE")
    if len(queries) > 1 or len(replies) > 1:
        warnings.add("DNS_PAIR_AMBIGUOUS")
        return None
    if not queries or not replies:
        return None
    query = queries[0]
    part, message = replies[0]
    if not query.qualified or not part.qualified:
        return None
    lag = part.at_us - query.at_us
    if lag <= 0 or part.ordinal <= query.ordinal:
        warnings.add("DNS_RESPONSE_ORDER")
        return None
    if lag > 10_000_000:
        warnings.add("DNS_RESPONSE_EXPIRED")
        return None
    return _Reply(message, lag, len(part.data))


def _admit(
    parts: tuple[Part, ...], policy: Policy, warnings: set[str]
) -> tuple[_Transactions, int, int]:
    transactions: defaultdict[_Identity, list[_Event]] = defaultdict(list)
    excluded = unavailable = 0
    for part in parts:
        message = parse_message(part.data, part.outbound)
        if message is None:
            warnings.add("DNS_UNSUPPORTED")
            warnings.add("QUESTION_UNAVAILABLE" if part.outbound else "RESPONSE_UNAVAILABLE")
            unavailable += int(part.outbound)
            if not part.qualified:
                warnings.add("UNQUALIFIED")
            continue
        name = message.name
        if policy.excluded_name(name):
            excluded += int(part.outbound)
            continue
        if policy.has_suffixes and name.startswith("_"):
            if policy.excluded_name(service_parent(name)):
                excluded += int(part.outbound)
            else:
                warnings.add("DNS_NAME_INCOMPARABLE")
                unavailable += int(part.outbound)
            continue
        if not part.qualified:
            # Retain as a possible duplicate, never as a source of evidence.
            warnings.add("UNQUALIFIED")
        key = part.client, message.transaction, name, message.kind
        transactions[key].append((part, message))
    return transactions, excluded, unavailable


def analyze_dns(parts: tuple[Part, ...], policy: Policy) -> Group:
    """Describe a single admitted UDP/53 scope (at most 128 parts, in capture order).

    Counts of unavailable observations include outbound questions without a usable
    pair. Qualified, readable questions among them still contribute label facts.
    The suffix is only a grouping key, not an ownership or resolver attribution.
    """
    # Count every occurrence before matching, including reuses outside the selected window.
    warnings: set[str] = set()
    transactions, excluded, unavailable = _admit(parts, policy, warnings)
    # Unreadable, unqualified or incomparable input could have changed any bucket.
    # Later, attributable pairing failures only affect their own selected window.
    incomplete = bool(warnings)
    groups: defaultdict[tuple[bool, str], list[_Sample]] = defaultdict(list)
    for (_, _, name, kind), events in transactions.items():
        queries = [p for p, _ in events if p.outbound]
        replies = [(p, m) for p, m in events if not p.outbound]
        reply = _match(queries, replies, warnings)
        if queries and reply is None:
            unavailable += len(queries)
            warnings.add("RESPONSE_UNAVAILABLE")
        label, _, suffix = name.partition(".")
        # Exact short names are not buckets for deeper names with that same suffix.
        bucket = (True, suffix) if "." in suffix else (False, name)
        for query in queries:
            if query.qualified:
                groups[bucket].append(_Sample(query.ordinal, query.at_us, label, kind, reply))
    signals = [
        _signal(g, trusted=policy.trusted_dns, incomplete=incomplete) for g in groups.values()
    ]
    signals.sort(key=lambda s: s.ordinals[0])
    return Group(tuple(signals), tuple(sorted(warnings)), excluded, unavailable)
