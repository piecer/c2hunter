"""Private storage representation and bounded public wire shape."""

import json
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from ipaddress import ip_address
from typing import Any

import pytest
from c2hunter_analysis.intelligence_matching import Observation, match_snapshot

from c2hunter_controller._discovery_document import ReviewDocument, decode
from c2hunter_controller._discovery_scope import ReviewScope, review_scope
from c2hunter_controller.c2_discovery_queue import _assemble

_AT = datetime(2026, 12, 2, tzinfo=UTC)
_COHORT_END = _AT + timedelta(seconds=7)


def _cohort_observations(peers: tuple[str, ...]) -> tuple[tuple[str, datetime, None, None], ...]:
    # Independent selector fixtures: eight outbound samples per peer, including
    # neutral reference peers that supply neither a rule nor a discovery hit.
    cohort = peers + tuple(f"2001:db8:ffff::{n}" for n in range(len(peers), 8))
    return tuple(
        (peer, _AT + timedelta(seconds=n), None, None) for peer in cohort for n in range(8)
    )


def _produced(
    scope: ReviewScope,
    indicators: tuple[str, ...] | None,
    at: datetime = _AT,
    *,
    labels: tuple[tuple[str, str], ...] = (),
) -> ReviewDocument:
    data = pin = None
    if indicators is not None:
        data = json.dumps(
            {
                "version": "local-ioc-v1",
                "revision": "test-v1",
                "approved_at": "2026-12-02T00:00:00Z",
                "expires_at": "2026-12-03T00:00:00Z",
                "indicators": [
                    {"kind": "IP", "value": peer, "source": "test"} for peer in indicators
                ]
                + [{"kind": kind, "value": value, "source": "test"} for kind, value in labels],
            }
        ).encode()
        pin = sha256(data).hexdigest()
    snapshot = match_snapshot(
        tuple(Observation(*row) for row in scope.observations),
        data=data,
        approved_sha256=pin,
        reviewed_at=at,
    )
    payload = _assemble("review-test", scope, snapshot, pin, at)
    return decode(payload, "review-test")


@pytest.mark.parametrize(
    ("state", "review_day", "observed_day", "outside"),
    [
        ("READY", 2, 2, 0),
        ("READY", 2, 1, 1),
        ("EXPIRED", 3, 3, 0),
        ("FUTURE", 1, 1, 0),
        ("MISSING", 2, 2, 0),
    ],
)
def test_only_ready_snapshots_count_outside_observations(
    state: str, review_day: int, observed_day: int, outside: int
) -> None:
    peer = "192.0.2.1"
    scope = ReviewScope(
        rules=(),
        behavior=(),
        observations=((peer, _AT.replace(day=observed_day), None, None),),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    saved = _produced(scope, None if state == "MISSING" else (peer,), _AT.replace(day=review_day))
    assert saved.observation_count == 1
    assert (saved.snapshot.state, saved.snapshot.outside_count) == (state, outside)
    expected = [peer] if state == "READY" and not outside else []
    assert [item.peer for item in saved.items] == expected
    if state != "READY":
        value = saved.model_dump(mode="json")
        value["snapshot"]["outside_count"] = 1
        _reject_replay(value)


def _reject_replay(value: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="^REVIEW_INVALID$"):
        decode(json.dumps(value, separators=(",", ":")).encode(), "review-test")


@pytest.mark.parametrize("veto", ["SOURCE_PARTIAL", "CAPTURE_CLOCK_UNCERTAINTY"])
def test_timing_credit_cannot_survive_a_capture_veto(veto: str) -> None:
    peer = "192.0.2.1"
    warnings = (
        "CAPTURE_CLOCK_UNOBSERVED",
        "INSUFFICIENT_STREAM_SAMPLES",
        "PRODUCER_COMPLETENESS_UNKNOWN",
    )
    rows = _cohort_observations((peer,)) + (("192.0.2.2", _AT, None, None),)
    limited = ReviewScope((), ((peer, 49, False),), rows, (*warnings, veto), 0)
    assert not _produced(limited, None, _COHORT_END).items[0].timing
    scope = ReviewScope((), ((peer, 49, True),), rows, warnings, 0)
    saved = _produced(scope, None, _COHORT_END)
    assert saved.items[0].timing
    value = saved.model_dump(mode="json")
    value["warnings"] = sorted([*warnings, veto])
    _reject_replay(value)


@pytest.mark.parametrize("kind", ["DOMAIN", "CERT_SHA256"])
def test_unavailable_pcap_original_allows_only_ip_hits(kind: str) -> None:
    peer = "192.0.2.1"
    warnings = ("PRODUCER_COMPLETENESS_UNKNOWN",)
    unavailable = ("PCAP_ORIGINAL_UNAVAILABLE", *warnings)
    stripped = ReviewScope((), (), ((peer, _AT, None, None),), unavailable, 0)
    assert _produced(stripped, (peer,)).items[0].kinds == ["IP"]
    label = "one.example.test" if kind == "DOMAIN" else "a" * 64
    fields = (label, None) if kind == "DOMAIN" else (None, label)
    scope = ReviewScope((), (), ((peer, _AT, *fields),), warnings, 0)
    saved = _produced(scope, (peer,), labels=((kind, label),))
    assert saved.items[0].kinds == [kind, "IP"]
    value = saved.model_dump(mode="json")
    value["warnings"] = list(unavailable)
    _reject_replay(value)


@pytest.mark.parametrize(("count", "excluded"), [(1, 255), (8191, 1)], ids=["peers", "rows"])
def test_exclusions_consume_raw_capacity_even_with_an_empty_pool(count: int, excluded: int) -> None:
    rows = (("192.0.2.1", _AT, None, None),) * count
    scope = ReviewScope((), (), rows, ("PRODUCER_COMPLETENESS_UNKNOWN",), excluded)
    saved = _produced(scope, None)
    assert saved.arms[-1].pool == 0 and saved.observation_count == count
    value = saved.model_dump(mode="json")
    value["excluded_peers"] += 1
    _reject_replay(value)


@pytest.mark.parametrize(
    ("hits", "field"), [(1, "observation_count"), (1, "excluded_peers"), (9, "observation_count")]
)
def test_behavior_requires_an_authorized_cohort_and_support_for_every_hit(
    hits: int, field: str
) -> None:
    peers = tuple(f"192.0.2.{n}" for n in range(1, hits + 1))
    scope = ReviewScope(
        rules=(),
        behavior=tuple((peer, 0, False) for peer in peers),
        observations=_cohort_observations(peers),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=256 - max(8, hits),
    )
    saved = _produced(scope, None, _COHORT_END)
    assert saved.observation_count == 8 * max(8, hits)
    assert saved.total == hits and saved.arms[-1].pool == hits
    value = saved.model_dump(mode="json")
    value[field] += -1 if field == "observation_count" else 1
    _reject_replay(value)


@pytest.mark.parametrize("mandatory", [False, True], ids=["reference", "hit"])
def test_cohort_shares_outbound_labels_only_with_eligible_peers(mandatory: bool) -> None:
    peers = tuple(f"192.0.2.{n}" for n in range(1, 10))
    names = tuple(f"d{n}.example.test" for n in range(8))
    # The last peer has eight domain observations. Those can supply a reference
    # stream, but cannot replace any of eight *other* peers' behavior samples.
    members = peers[:8] if mandatory else peers[:7] + peers[-1:]
    rows = tuple(
        (p, at, names[at.second] if p == peers[-1] else None, None)
        for p, at, _, _ in _cohort_observations(members)
    )
    if mandatory:
        rows += tuple((peers[-1], _AT, name, None) for name in names)
    else:
        rows += ((peers[7], _AT, None, None),)  # The ninth peer is a rule-only omission.
    scope = ReviewScope(
        rules=tuple((p, 90) for p in peers[1:8]),
        behavior=tuple((p, 49, False) for p in (members if mandatory else peers[:1])),
        observations=rows,
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=247,
    )
    labels = tuple(("DOMAIN", name) for name in names)
    saved = _produced(scope, (peers[-1],), _COHORT_END, labels=labels)
    assert saved.arms[-1].pool == 9 and saved.observation_count == (72 if mandatory else 65)
    value = saved.model_dump(mode="json")
    value["observation_count"] -= 1
    _reject_replay(value)


@pytest.mark.parametrize("mixed", [False, True], ids=["only-certificates", "with-domains"])
@pytest.mark.parametrize("behavior", [False, True], ids=["reference", "hit"])
def test_inbound_certificates_cannot_supply_outbound_cohort_samples(
    mixed: bool, behavior: bool
) -> None:
    peers = ("192.0.2.1", "192.0.2.2")
    target = peers[0] if behavior else peers[1]
    names = tuple(f"d{n}.example.test" for n in range(8)) if mixed else ()
    certs = ("a" * 64,) if mixed else ("a" * 64, "b" * 64)
    outbound = tuple(
        (p, at, names[at.second] if p == target and mixed else None, None)
        for p, at, _, _ in _cohort_observations(peers)
    )
    scope = ReviewScope(
        rules=(),
        behavior=((peers[0], 49, False),),
        observations=outbound + tuple((target, _AT, None, cert) for cert in certs),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=248,
    )
    labels = tuple(("DOMAIN", name) for name in names) + tuple(("CERT_SHA256", c) for c in certs)
    saved = _produced(scope, (target,), _COHORT_END, labels=labels)
    assert saved.observation_count == 64 + len(certs)
    assert saved.items[0].distinct == 1 + len(labels)
    value = saved.model_dump(mode="json")
    value["observation_count"] -= 1
    _reject_replay(value)


@pytest.mark.parametrize("outside", [2, 7])
def test_each_ioc_peer_requires_an_in_window_observation(outside: int) -> None:
    hits = tuple(f"192.0.2.{n}" for n in range(1, 7))
    other = "192.0.2.7"
    # The cohort predates approval. Keep the original seven observations and
    # vary only how many of those seven are outside the matching window.
    support = tuple(
        (peer, at.replace(day=1), None, None)
        for peer, at, _, _ in _cohort_observations((*hits, other))
    )
    scope = ReviewScope(
        rules=((hits[0], 0),),
        behavior=((hits[0], 50, False), (other, 90, False)),
        observations=support
        + tuple((peer, _AT, None, None) for peer in hits)
        + ((other, _AT.replace(day=1), None, None),),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    saved = _produced(scope, hits)
    assert saved.observation_count == len(support) + 7
    assert saved.snapshot.outside_count == len(support) + 1
    assert {row.peer for row in saved.items if row.kinds} == set(hits)
    assert any(row.kinds and row.reason == "BUDGET_LIMIT" for row in saved.items)
    value = saved.model_dump(mode="json")
    value["snapshot"]["outside_count"] = len(support) + outside
    _reject_replay(value)


@pytest.mark.parametrize("include_ip", [False, True])
def test_distinct_names_and_certificates_need_separate_in_window_rows(include_ip: bool) -> None:
    peer = "192.0.2.1"
    first, second, cert = "one.example.test", "two.example.test", "a" * 64
    scope = ReviewScope(
        rules=(),
        behavior=(),
        observations=(
            (peer, _AT, first, None),
            (peer, _AT, second, None),
            (peer, _AT, None, cert),
        ),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    labels = (("DOMAIN", first), ("DOMAIN", second), ("CERT_SHA256", cert))
    saved = _produced(scope, (peer,) if include_ip else (), labels=labels)
    assert (saved.observation_count, saved.snapshot.outside_count) == (3, 0)
    assert saved.items[0].distinct == (4 if include_ip else 3)
    value = saved.model_dump(mode="json")
    value["snapshot"]["outside_count"] = 1
    _reject_replay(value)


@pytest.mark.parametrize(
    ("domains", "certificates", "shared"),
    [(2047, 0, False), (0, 2047, False), (1024, 1023, False), (1024, 1023, True)],
    ids=["domains", "certificates", "separate-kinds", "shared-mixed"],
)
def test_distinct_indicators_must_fit_one_snapshot(
    domains: int, certificates: int, shared: bool
) -> None:
    first, second, ip = ("192.0.2.1", "192.0.2.2", "192.0.2.3")
    names = tuple(f"n{n}.example.test" for n in range(domains))
    certs = tuple(f"{n:064x}" for n in range(certificates))
    labels = tuple(("DOMAIN", n) for n in names) + tuple(("CERT_SHA256", c) for c in certs)
    outbound = tuple((first, _AT, name, None) for name in names)
    presenter = second if domains and not shared else first
    inbound = tuple((presenter, _AT, None, cert) for cert in certs)
    rows: tuple[tuple[str, datetime, str | None, str | None], ...] = outbound + inbound
    if shared:
        rows += tuple((second, at, name, cert) for _, at, name, cert in rows)
    # Leave one spare observation at first, but no extra indicator key.
    rows += (rows[0], (ip, _AT, None, None))
    scope = ReviewScope((), (), rows, ("PRODUCER_COMPLETENESS_UNKNOWN",), 0)
    saved = _produced(scope, (ip,), labels=labels)
    assert len(labels) + 1 == 2048 and saved.items[0].peer == first
    if shared:
        assert sum(row.distinct for row in saved.items) > 2048
    value = saved.model_dump(mode="json")
    value["items"][0]["distinct"] += 1
    _reject_replay(value)


@pytest.mark.parametrize("kind", ["DOMAIN", "CERT_SHA256"])
def test_mixed_hit_needs_a_key_of_each_kind_beside_distinct_peer_ips(kind: str) -> None:
    first, second = ("192.0.2.1", "192.0.2.2")
    names = tuple(f"n{n}.example.test" for n in range(2045 if kind == "DOMAIN" else 1))
    certs = tuple(f"{n:064x}" for n in range(2045 if kind == "CERT_SHA256" else 1))
    labels = tuple(("DOMAIN", n) for n in names) + tuple(("CERT_SHA256", c) for c in certs)
    rows = tuple(
        (first, _AT, n if k == "DOMAIN" else None, n if k == "CERT_SHA256" else None)
        for k, n in labels
        if k == kind
    )
    scope = ReviewScope(
        rules=(),
        behavior=(),
        observations=rows + (rows[0], (second, _AT, names[0], None), (second, _AT, None, certs[0])),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    saved = _produced(scope, (first, second), labels=labels)
    assert [item.distinct for item in saved.items] == [2046, 3]
    value = saved.model_dump(mode="json")
    value["items"][0]["distinct"] += 1
    _reject_replay(value)


def _mixed_capacity_review() -> ReviewDocument:
    first, second = ("192.0.2.1", "192.0.2.2")
    certs = tuple(f"{n:064x}" for n in range(2046))
    name = "one.example.test"
    outbound = tuple(
        (p, at, name if p == first else None, None)
        for p, at, _, _ in _cohort_observations((first, second))
    )
    scope = ReviewScope(
        rules=(),
        behavior=((first, 49, True),),
        observations=outbound
        + tuple((second, _AT, None, cert) for cert in certs)
        + tuple((first, _AT, None, cert) for cert in certs[:2]),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=248,
    )
    labels = (("DOMAIN", name),) + tuple(("CERT_SHA256", c) for c in certs)
    saved = _produced(scope, (second,), _COHORT_END, labels=labels)
    assert [row.distinct for row in saved.items] == [3, 2047]
    assert saved.observation_count == 64 + len(certs) + 2
    return saved


def test_snapshot_capacity_limits_outbound_overlap_of_a_mixed_hit() -> None:
    saved = _mixed_capacity_review()
    # Only one domain fits beside the second peer's keys. The first peer
    # therefore needs two inbound rows in addition to its outbound samples.
    value = saved.model_dump(mode="json")
    value["observation_count"] -= 1
    _reject_replay(value)


def test_repeated_in_window_sightings_cannot_supply_two_distinct_peer_ips() -> None:
    peer = "192.0.2.1"
    scope = ReviewScope(
        rules=(),
        behavior=(),
        observations=((peer, _AT, None, None),) * 2,
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    saved = _produced(scope, (peer, peer))
    assert saved.observation_count == 2 and saved.items[0].distinct == 1
    value = saved.model_dump(mode="json")
    value["items"][0]["distinct"] = 2
    _reject_replay(value)


def test_in_window_labels_cannot_borrow_another_items_only_observation() -> None:
    peer, other = "192.0.2.1", "192.0.2.2"
    # An IP-only second item needs just one row, unlike a behavior hit. Also
    # exercise the same boundary when the other row is not itself an IOC hit.
    scope = ReviewScope(
        rules=((other, 20),),
        behavior=(),
        observations=((peer, _AT, "one.example.test", None), (other, _AT, None, None)),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    for indicators in ((peer, other), (peer,)):
        saved = _produced(scope, indicators, labels=(("DOMAIN", "one.example.test"),))
        assert saved.observation_count == 2 and saved.items[0].kinds == ["DOMAIN", "IP"]
        assert [item.peer for item in saved.items] == list(indicators)
        value = saved.model_dump(mode="json")
        value["items"][0]["distinct"] = 3
        _reject_replay(value)


_BEHAVIOR, _IOC, _BOTH = "192.0.2.1", "192.0.2.2", "192.0.2.3"


def _mixed_review() -> dict[str, Any]:
    peers = tuple(f"198.51.100.{n}" for n in range(1, 7))
    scope = ReviewScope(
        rules=tuple((peer, 80) for peer in peers[:5]) + ((peers[5], 0),),
        behavior=(
            (peers[0], 20, False),
            (peers[5], 10, False),
            (_BEHAVIOR, 0, False),
            (_BOTH, 5, False),
        ),
        observations=_cohort_observations((*peers, _BEHAVIOR, _IOC, _BOTH)),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    saved = _produced(scope, (peers[1], _IOC, _BOTH), _COHORT_END)
    rules, behavior, ioc, combined = saved.arms
    # The first two rules each lack one signal, the third has no item at all.
    assert rules.selected == list(peers[:5])
    assert behavior.gained == [_BOTH, _BEHAVIOR]
    assert ioc.gained == [_IOC, _BOTH]
    assert combined.gained == [_BOTH, _IOC]
    for arm in (behavior, ioc, combined):
        assert arm.selected == arm.gained + list(peers[:3])
        assert arm.displaced == list(peers[3:5])
    return saved.model_dump(mode="json")


@pytest.mark.parametrize(
    ("arm_index", "slot", "peer"), [(0, 4, _BEHAVIOR), (1, 1, _IOC), (2, 0, _BEHAVIOR)]
)
def test_rule_free_selections_require_the_arms_own_evidence(
    arm_index: int, slot: int, peer: str
) -> None:
    value = _mixed_review()
    value["arms"][arm_index]["selected"][slot] = peer
    _refresh_differences(value)
    _reject_replay(value)


def _refresh_differences(value: dict[str, Any]) -> None:
    # Keep both ordered differences exact even when the baseline itself is changed.
    arms = value["arms"]
    rules = arms[0]["selected"]
    for arm in arms:
        arm["gained"] = [p for p in arm["selected"] if p not in rules]
        arm["displaced"] = [p for p in rules if p not in arm["selected"]]


@pytest.mark.parametrize(("size", "slot"), [(1, 0), (2, 1), (3, 1), (3, 2)])
def test_replay_requires_exactly_the_available_reservations(size: int, slot: int) -> None:
    peers = tuple(f"192.0.2.{n}" for n in range(1, size + 1))
    scope = ReviewScope(
        rules=(),
        behavior=(),
        observations=tuple((peer, _AT, None, None) for peer in peers),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    saved = _produced(scope, peers)
    assert [row.peer for row in saved.items if row.reason == "DISCOVERY_RESERVED"] == list(
        peers[:2]
    )
    value = saved.model_dump(mode="json")
    value["items"][slot]["reason"] = "RANKED" if slot < 2 else "DISCOVERY_RESERVED"
    _reject_replay(value)


def _contested_reservations() -> dict[str, Any]:
    high, first, second, ioc, behavior = peers = tuple(f"192.0.2.{n}" for n in (5, 10, 2, 1, 3))
    rules = ("198.51.100.1", "198.51.100.2", "198.51.100.3")
    scope = ReviewScope(
        rules=tuple((peer, 80) for peer in rules),
        behavior=((high, 20, False), (first, 10, False), (second, 10, False), (behavior, 99, True)),
        observations=_cohort_observations(peers + rules),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    saved = _produced(scope, peers[:4], _COHORT_END)
    assert [row.peer for row in saved.items] == list(peers)
    assert saved.selected_count == 2 and saved.omitted_count == 3
    assert saved.arms[1].selected == [behavior, high, *rules]
    assert saved.arms[2].selected == [ioc, first, *rules]
    assert saved.arms[3].selected == [high, first, *rules]
    return saved.model_dump(mode="json")


@pytest.mark.parametrize(
    "pair", [(1, 2), (0, 2), (0, 3), (0, 4)], ids=["score", "tie", "ioc", "behavior"]
)
def test_combined_reservations_must_beat_omitted_peers(pair: tuple[int, int]) -> None:
    value = _contested_reservations()
    items = value["items"]
    # Preserve both ordered partitions, two reserved reasons and exact differences.
    chosen = [items[i] for i in pair]
    rest = [row for i, row in enumerate(items) if i not in pair]
    for row in chosen:
        row["reason"] = "DISCOVERY_RESERVED"
    for row in rest:
        row["reason"] = "BUDGET_LIMIT"
    value["items"] = chosen + rest
    value["arms"][-1]["selected"][:2] = [row["peer"] for row in chosen]
    _refresh_differences(value)
    _reject_replay(value)


@pytest.mark.parametrize("arm_index", [1, 2, 3])
@pytest.mark.parametrize("slot", [0, 2], ids=["reversed", "after-rule"])
def test_each_arm_starts_with_its_ordered_reservations(arm_index: int, slot: int) -> None:
    value = _contested_reservations()
    selected = value["arms"][arm_index]["selected"]
    selected[1], selected[slot] = selected[slot], selected[1]
    _refresh_differences(value)
    _reject_replay(value)


@pytest.mark.parametrize("arm_index", [1, 2])
def test_single_signal_arms_cannot_reserve_a_lower_priority_eligible_peer(arm_index: int) -> None:
    value = _contested_reservations()
    # The lower-scoring BOTH peer is also lexically behind the IOC tie winner.
    value["arms"][arm_index]["selected"][1] = "192.0.2.2"
    _refresh_differences(value)
    _reject_replay(value)


def _hidden_rules(with_gain: bool) -> dict[str, Any]:
    peers = tuple(f"198.51.100.{n}" for n in range(1, 7))
    extra = (_BOTH,) if with_gain else ()
    scope = ReviewScope(
        rules=tuple((peer, 0) for peer in peers),
        behavior=tuple((peer, 0, False) for peer in extra),
        observations=_cohort_observations(peers + extra)
        if with_gain
        else tuple((peer, _AT, None, None) for peer in peers),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    saved = _produced(scope, extra or None, _COHORT_END if with_gain else _AT)
    assert [item.peer for item in saved.items] == list(extra)
    assert saved.arms[0].selected == list(peers[:5])
    for arm in saved.arms[1:]:
        assert arm.selected == list((extra + peers)[:5])
        assert arm.gained == list(extra)
    return saved.model_dump(mode="json")


@pytest.mark.parametrize("field", ["observation_count", "excluded_peers"])
def test_rule_only_peers_are_not_free_observations_or_excluded_peers(field: str) -> None:
    # Use an IOC-only gain so seven observations suffice without a behavior cohort.
    peers = tuple(f"198.51.100.{n}" for n in range(1, 7))
    scope = ReviewScope(
        rules=tuple((peer, 0) for peer in peers),
        behavior=(),
        observations=tuple((peer, _AT, None, None) for peer in (*peers, _BOTH)),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    saved = _produced(scope, (_BOTH,))
    assert [row.peer for row in saved.items] == [_BOTH]
    assert saved.arms[0].selected == list(peers[:5])
    assert saved.arms[1].selected == saved.arms[0].selected
    for arm in saved.arms[2:]:
        assert arm.selected == [_BOTH, *peers[:4]] and arm.gained == [_BOTH]
    value = saved.model_dump(mode="json")
    # One visible item plus six rule-only peers, one of them outside the top five.
    pool = value["arms"][-1]["pool"]
    assert pool == value["observation_count"] == 7
    value[field] = pool - 1 if field == "observation_count" else 257 - pool
    _reject_replay(value)


@pytest.mark.parametrize("arm_index", [1, 2, 3])
def test_ranked_additions_keep_the_selector_tie_order(arm_index: int) -> None:
    peers = tuple(f"192.0.2.{i}" for i in range(1, 7))
    scope = ReviewScope(
        rules=(),
        behavior=tuple((peer, 50, False) for peer in peers),
        observations=_cohort_observations(peers),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    value = _produced(scope, peers, _COHORT_END).model_dump(mode="json")
    selected = value["arms"][arm_index]["selected"]
    assert selected == list(peers[:5])
    selected[2], selected[3] = selected[3], selected[2]
    _refresh_differences(value)
    _reject_replay(value)


def _scored_review(
    rules: tuple[tuple[str, int], ...], additions: tuple[str, ...], *, hidden: tuple[str, ...] = ()
) -> dict[str, Any]:
    peers = tuple(peer for peer, _ in rules) + additions
    visible = tuple(peer for peer in peers if peer not in hidden)
    scope = ReviewScope(
        rules=rules,
        behavior=tuple((peer, 55, False) for peer in visible),
        observations=_cohort_observations(peers),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    return _produced(scope, visible, _COHORT_END).model_dump(mode="json")


@pytest.mark.parametrize("arm_index", [1, 2, 3])
@pytest.mark.parametrize("hidden", [False, True])
def test_shared_ranked_peers_cannot_switch_sides_of_a_rule(arm_index: int, hidden: bool) -> None:
    first, second, ranked, rule = peers = tuple(f"2001:db8::{i}" for i in range(1, 5))
    visible = peers[:-1] if hidden else peers
    scope = ReviewScope(
        rules=(("2001:0db8::4", 0),),  # The private spelling sorts before the ranked addition.
        behavior=tuple((peer, 0, False) for peer in visible),
        observations=_cohort_observations(peers),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    value = _produced(scope, visible, _COHORT_END).model_dump(mode="json")
    assert all(arm["selected"] == [first, second, rule, ranked] for arm in value["arms"][1:])
    # Both ordered differences and each arm's own rule and addition prefixes still agree.
    value["arms"][arm_index]["selected"][2:] = [ranked, rule]
    _reject_replay(value)


@pytest.mark.parametrize("arm_index", [1, 2])
def test_shared_rank_order_survives_the_last_slot_cutoff(arm_index: int) -> None:
    peers = tuple(f"192.0.2.{i}" for i in range(1, 9))
    i1, i2, b3, i4, rule, shared, b7, b8 = peers
    high = "198.51.100.1"
    scope = ReviewScope(
        rules=((high, 90), (rule, 0)),
        behavior=((b7, 99, False), (b8, 99, False), (b3, 0, False), (shared, 0, False)),
        observations=_cohort_observations((*peers, high)),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    value = _produced(scope, (i1, i2, i4, shared), _COHORT_END).model_dump(mode="json")
    _, behavior, ioc, combined = value["arms"]
    assert behavior["selected"] == [b7, b8, high, b3, rule]
    assert ioc["selected"] == [i1, i2, high, i4, rule]
    assert combined["selected"] == [shared, i1, high, i2, b3]
    # Only COMBINED reserves shared. The other two arms must agree which peer wins,
    # even though neither has room to show both and the rule's score is hidden.
    value["arms"][arm_index]["selected"][-1] = shared
    _refresh_differences(value)
    _reject_replay(value)


def test_distinct_additions_must_allow_one_position_for_a_shared_rule() -> None:
    peers = tuple(f"192.0.2.{i}" for i in range(1, 8))
    b1, b2, i1, i2, early, rule, late = peers
    high = "198.51.100.1"
    scope = ReviewScope(
        rules=((high, 90), (rule, 0)),
        behavior=tuple((peer, 0, False) for peer in (b1, b2, late)),
        observations=_cohort_observations((*peers, high)),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    value = _produced(scope, (i1, i2, early), _COHORT_END).model_dump(mode="json")
    _, behavior, ioc, combined = value["arms"]
    assert behavior["selected"] == [b1, b2, high, rule, late]
    assert ioc["selected"] == [i1, i2, high, early, rule]
    assert combined["selected"] == [i1, i2, high, b1, b2]
    # No spelling of the rule can place it after late but before early.
    behavior["selected"][-2:] = [late, rule]
    ioc["selected"][-2:] = [rule, early]
    _reject_replay(value)


@pytest.mark.parametrize("arm_index", [1, 2, 3])
def test_ranked_addition_cannot_precede_a_visible_positive_rule(arm_index: int) -> None:
    hidden, positive = "203.0.113.1", "203.0.113.2"
    new = (_BEHAVIOR, _IOC, _BOTH)
    value = _scored_review(((hidden, 90), (positive, 85)), new, hidden=(hidden,))
    selected = value["arms"][arm_index]["selected"]
    assert selected == [*new[:2], hidden, positive, new[2]]
    # Keep both prefixes intact. The hidden rule cannot mask a rise from zero to 85.
    selected.insert(2, selected.pop())
    _refresh_differences(value)
    _reject_replay(value)


@pytest.mark.parametrize(
    ("order", "scores", "visible", "changed", "score"),
    [
        ((1, 3, 2), (80, 80, 79), (1, 2), 2, 80),
        ((1, 4, 3, 2), (80, 80, 79, 78), (1, 2), 2, 79),
        ((9, 1, 5, 4, 3, 2), (90, 80, 80, 79, 78, 77), (1, 2), 2, 78),
        ((3, 2), (100, 99), (2,), 2, 100),
        ((3, 2), (1, 0), (3,), 3, 0),
    ],
    ids=["sandwich", "chain", "omitted", "ceiling", "floor"],
)
def test_hidden_rules_must_fit_the_integer_score_interval(
    order: tuple[int, ...],
    scores: tuple[int, ...],
    visible: tuple[int, ...],
    changed: int,
    score: int,
) -> None:
    peers = tuple(f"192.0.2.{n}" for n in order)
    scope = ReviewScope(
        rules=tuple(zip(peers, scores, strict=True)),
        behavior=(),
        observations=tuple((peer, _AT, None, None) for peer in peers),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    saved = _produced(scope, tuple(f"192.0.2.{n}" for n in visible))
    assert all(arm.selected == list(peers[:5]) for arm in saved.arms)
    value = saved.model_dump(mode="json")
    # Each descending IPv4 tie key consumes one point, even across hidden scores.
    (item,) = [row for row in value["items"] if row["peer"] == f"192.0.2.{changed}"]
    item["rule_score"] = score
    _reject_replay(value)


@pytest.mark.parametrize("chain", [False, True], ids=["earlier-rule", "forced-positive"])
def test_ranked_addition_cannot_displace_a_hidden_rule_at_its_minimum(chain: bool) -> None:
    leaders = (("198.51.100.1", 90), ("198.51.100.2", 80))
    early, ranked, middle, late = (f"203.0.113.{n}" for n in range(2, 6))
    additions = (_BEHAVIOR, _IOC, ranked)

    def produce(tail: tuple[tuple[str, int], ...]) -> dict[str, Any]:
        rules = leaders + tail
        peers = tuple(peer for peer, _ in rules) + additions
        scope = ReviewScope(
            rules=rules,
            behavior=(),
            observations=tuple((p, _AT, None, None) for p in peers),
            warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
            excluded=0,
        )
        return _produced(scope, additions).model_dump(mode="json")

    # A zero-score addition can displace a later zero rule. But late before
    # middle in RULE forces late above zero, even though neither has an item.
    tied = produce(((late, 0),))
    assert tied["arms"][-1]["selected"][-1] == ranked
    value = produce(((late, 1), (middle, 0)) if chain else ((early, 0),))
    for arm in value["arms"][2:]:
        assert arm["selected"][-1] == (late if chain else early)
        arm["selected"][-1] = ranked
    _refresh_differences(value)
    value["items"][-1]["reason"] = "RANKED"
    value.update(selected_count=3, omitted_count=0)
    _reject_replay(value)


def test_hidden_rule_beating_an_omitted_addition_needs_room_below_its_predecessor() -> None:
    first, middle, addition, last = tuple(f"203.0.113.{n}" for n in range(1, 5))
    peers = (_BEHAVIOR, _IOC, first, middle, addition, last)
    scope = ReviewScope(
        rules=((first, 1), (middle, 1), (last, 1)),
        behavior=(),
        observations=tuple((p, _AT, None, None) for p in peers),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    value = _produced(scope, (_BEHAVIOR, _IOC, first, addition)).model_dump(mode="json")
    assert value["arms"][-1]["selected"] == [_BEHAVIOR, _IOC, first, middle, last]
    # Setting first to zero forces the hidden suffix to zero as well. The
    # addition still loses to first and middle, but now beats last on the tie.
    (winner,) = [row for row in value["items"] if row["peer"] == first]
    winner["rule_score"] = 0
    _reject_replay(value)


@pytest.mark.parametrize("score", [0, 80])
def test_ranked_ipv4_ties_span_hidden_rules_and_private_ipv6_keys(score: int) -> None:
    high, first, hidden = "203.0.113.9", "192.0.2.10", "192.0.2.2"
    private, last = "2001:db8::1", "203.0.113.1"
    rules = ((high, 99), (last, score), ("2001:0db8::1", score), (hidden, score), (first, score))
    value = _scored_review(rules, (), hidden=(high, hidden))
    assert {row["peer"] for row in value["items"]} == {first, private, last}
    for arm in value["arms"]:
        assert arm["selected"] == [high, first, hidden, private, last]
        # Reverse just the visible IPv4 pair, keeping all arm prefixes consistent.
        arm["selected"][1], arm["selected"][4] = last, first
    _reject_replay(value)


_ADDITION, _RULE = "2001:db8::1", "203.0.113.1"


def _addition_review(arm_index: int, leaders: tuple[str, ...], score: int) -> dict[str, Any]:
    reserved = (_BEHAVIOR, _IOC)
    # In the other two discovery arms, the addition is either reserved or ineligible.
    anomalies = reserved if arm_index == 1 else ()
    hits = (() if arm_index == 1 else reserved) + (() if arm_index == 3 else (_ADDITION,))
    peers = (*reserved, *leaders, _RULE, _ADDITION)
    scope = ReviewScope(
        rules=tuple((peer, 90) for peer in leaders) + ((_RULE, score),),
        behavior=tuple((peer, 60, False) for peer in anomalies)
        + ((_RULE, 90, False), ("2001:0db8::1", 10, False)),
        observations=_cohort_observations(peers),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    return _produced(scope, hits, _COHORT_END).model_dump(mode="json")


@pytest.mark.parametrize("arm_index", [1, 2, 3])
def test_only_the_arm_ranking_an_ipv6_addition_compares_its_canonical_key(arm_index: int) -> None:
    high = "203.0.113.9"
    value = _addition_review(arm_index, (high,), 0)
    selected = value["arms"][arm_index]["selected"]
    assert selected == [_BEHAVIOR, _IOC, high, _ADDITION, _RULE]
    selected[-2:] = [_RULE, _ADDITION]
    _reject_replay(value)


@pytest.mark.parametrize("arm_index", [1, 2, 3])
def test_omitted_eligible_addition_beats_a_later_zero_rule_at_the_cutoff(arm_index: int) -> None:
    leaders = ("203.0.113.8", "203.0.113.9")  # Neither positive rule has a visible score.
    value = _addition_review(arm_index, leaders, 1)
    tied = _addition_review(arm_index, leaders, 0)
    prefix = [_BEHAVIOR, _IOC, *leaders]
    assert value["arms"][arm_index]["selected"] == [*prefix, _RULE]
    assert tied["arms"][arm_index]["selected"] == [*prefix, _ADDITION]
    if arm_index == 3:
        # Keep COMBINED's selected partition, reasons and ordered differences intact.
        (winner,) = [row for row in value["items"] if row["peer"] == _RULE]
        winner["rule_score"] = 0
        _reject_replay(value)
    else:
        tied["arms"][arm_index]["selected"][-1] = _RULE
        _refresh_differences(tied)
        _reject_replay(tied)


@pytest.mark.parametrize("last_score", [0, 59])
def test_rule_baseline_must_rank_its_displaced_tail_by_visible_scores(last_score: int) -> None:
    rules = tuple(f"203.0.113.{i}" for i in range(1, 6))
    scores = (90, 80, 70, 60, last_score)
    value = _scored_review(tuple(zip(rules, scores, strict=True)), (_BEHAVIOR, _IOC))
    baseline, *discovery = value["arms"]
    assert baseline["selected"] == list(rules)
    assert all(arm["displaced"] == list(rules[-2:]) for arm in discovery)
    # No discovery arm ranks either of these peers; only the baseline can detect this.
    baseline["selected"][-2:] = reversed(rules[-2:])
    _refresh_differences(value)
    _reject_replay(value)


@pytest.mark.parametrize("score", [0, 80])
@pytest.mark.parametrize("hidden_tail", [False, True])
def test_omitted_ipv4_rule_wins_a_visible_tie_at_the_cutoff(score: int, hidden_tail: bool) -> None:
    peers = tuple(f"192.0.2.{n}" for n in range(1, 7))
    hidden = (peers[3],) if hidden_tail else ()

    def produce(last: int) -> dict[str, Any]:
        scores = (90, 90, 90, score if hidden_tail else 90, score, last)
        return _scored_review(tuple(zip(peers, scores, strict=True)), (), hidden=hidden)

    value = produce(score + 1)
    tied = produce(score)
    before = [*peers[:3], peers[5], peers[3]] if hidden_tail else [*peers[:4], peers[5]]
    assert all(arm["selected"] == before for arm in value["arms"])
    assert all(arm["selected"] == list(peers[:5]) for arm in tied["arms"])
    # Only change the score: .6 can no longer displace .5, even before a hidden tail.
    (winner,) = [row for row in value["items"] if row["peer"] == peers[5]]
    winner["rule_score"] = score
    _reject_replay(value)


@pytest.mark.parametrize("arm_index", [0, 1, 2, 3])
def test_ranked_peer_cannot_displace_a_higher_scoring_visible_rule(arm_index: int) -> None:
    rules = tuple(f"203.0.113.{i}" for i in range(1, 7))
    scores = (90, 80, 70, 60, 50, 40)
    new = (_BEHAVIOR, _IOC, _BOTH)
    value = _scored_review(tuple(zip(rules, scores, strict=True)), new, hidden=(rules[4],))
    selected = value["arms"][arm_index]["selected"]
    if arm_index == 0:
        # The last selected rule has no item; the visible 40 still cannot beat 60.
        assert selected == list(rules[:5])
        selected[-2] = rules[5]
    else:
        assert selected == [*new[:2], *rules[:3]]
        selected[-1] = new[2]
    if arm_index == 3:
        # Keep the evidence partition exact after exchanging the two BOTH peers.
        for row in value["items"]:
            if row["peer"] == rules[2]:
                row["reason"] = "BUDGET_LIMIT"
            elif row["peer"] == new[2]:
                row["reason"] = "RANKED"
        value["items"].sort(key=lambda row: (row["reason"] == "BUDGET_LIMIT", row["peer"]))
    _refresh_differences(value)
    _reject_replay(value)


@pytest.mark.parametrize("arm_index", [1, 2, 3])
def test_reservation_cannot_displace_a_higher_ranked_rule_first(arm_index: int) -> None:
    value = _hidden_rules(True)
    # Leave the reservation first and preserve relative order, but skip the best rule.
    selected = value["arms"][arm_index]["selected"]
    selected[1:] = value["arms"][0]["selected"][1:]
    _refresh_differences(value)
    _reject_replay(value)


@pytest.mark.parametrize("arm_index", [1, 2, 3])
def test_a_single_reserved_peer_precedes_every_rule(arm_index: int) -> None:
    value = _hidden_rules(True)
    selected = value["arms"][arm_index]["selected"]
    selected[0], selected[1] = selected[1], selected[0]
    _refresh_differences(value)
    _reject_replay(value)


@pytest.mark.parametrize("arm_index", [1, 2, 3])
@pytest.mark.parametrize("with_gain", [False, True])
def test_replay_cannot_gain_an_unselected_rule_only_peer(arm_index: int, with_gain: bool) -> None:
    value = _hidden_rules(with_gain)
    # The sixth rule fits the pool and the differences, but isn't new evidence.
    value["arms"][arm_index]["selected"][-1] = "198.51.100.6"
    _refresh_differences(value)
    _reject_replay(value)


def test_replay_cannot_gain_an_unselected_rule_even_with_matching_behavior() -> None:
    value = _mixed_review()
    value["arms"][1]["selected"][1] = "198.51.100.6"
    _refresh_differences(value)
    _reject_replay(value)


@pytest.mark.parametrize("arm_index", [1, 2, 3])
def test_without_additions_replay_keeps_the_exact_rule_order(arm_index: int) -> None:
    value = _hidden_rules(False)
    value["arms"][arm_index]["selected"].reverse()
    _reject_replay(value)


def test_ranked_discovery_can_interleave_but_not_reorder_surviving_rules() -> None:
    first, ranked, second = "192.0.2.2", "192.0.2.3", "192.0.2.4"
    reserved = ("198.51.100.1", "198.51.100.2")
    scope = ReviewScope(
        rules=((second, 0), (first, 0)),
        behavior=tuple((peer, 99, False) for peer in reserved) + ((ranked, 0, False),),
        observations=_cohort_observations((*reserved, first, ranked, second)),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    saved = _produced(scope, (first,), _COHORT_END)
    assert saved.arms[-1].selected == [*reserved, first, ranked, second]
    assert saved.arms[-1].gained == [*reserved, ranked]
    assert [row.peer for row in saved.items] == [first, *reserved, ranked]
    value = saved.model_dump(mode="json")
    selected = value["arms"][-1]["selected"]
    selected[2], selected[4] = selected[4], selected[2]
    _reject_replay(value)


@pytest.mark.parametrize("arm_index", [1, 2, 3])
def test_arm_selections_and_overlaps_must_fit_one_rule_pool(arm_index: int) -> None:
    value = _mixed_review()
    # All six rule slots are accounted for, including the unselected score-zero item.
    value["arms"][arm_index]["selected"][-1] = "203.0.113.1"
    _refresh_differences(value)
    _reject_replay(value)


def test_replay_requires_selected_items_before_omissions_not_the_arm_order() -> None:
    value = _mixed_review()
    items = value["items"]
    cut = value["selected_count"]
    selected = value["arms"][-1]["selected"]
    assert [row["peer"] for row in items[:cut]] != selected[:cut]
    assert items[cut - 1]["peer"] in selected and items[cut]["peer"] not in selected
    items[cut - 1], items[cut] = items[cut], items[cut - 1]
    _reject_replay(value)


@pytest.mark.parametrize("start", [0, 5], ids=["selected", "omitted"])
@pytest.mark.parametrize("slot", [0, 1, 2, 3], ids=["score", "peer", "both-ioc", "ioc-behavior"])
def test_evidence_order_within_each_partition(start: int, slot: int) -> None:
    # Both partitions have the same tier, score and lexical tie boundaries.
    groups = [tuple(f"2001:db8::{g}:{n}" for n in (5, 10, 2, 4, 3)) for g in (1, 2)]
    rules: list[tuple[str, int]] = []
    behavior: list[tuple[str, int, bool]] = []
    for group, score in zip(groups, (80, 0), strict=True):
        high, first, second, ioc, only_behavior = group
        # Keep the private rule spelling that puts :2 before :10 on a rule tie.
        legacy = second.replace("db8", "0db8")
        rules.extend((peer, score) for peer in (high, first, legacy, ioc, only_behavior))
        behavior.extend([(high, 20, False), (first, 10, False), (second, 10, False)])
        behavior.append((only_behavior, 100, False))
    scope = ReviewScope(
        rules=tuple(rules),
        behavior=tuple(behavior),
        observations=_cohort_observations(groups[0] + groups[1]),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    saved = _produced(scope, groups[0][:4] + groups[1][:4], _COHORT_END)
    assert saved.arms[-1].selected[:2] == [groups[0][2], groups[0][1]]
    assert saved.selected_count == saved.omitted_count == 5
    assert [item.peer for item in saved.items] == list(groups[0] + groups[1])
    value = saved.model_dump(mode="json")
    items = value["items"]
    i = start + slot
    items[i], items[i + 1] = items[i + 1], items[i]
    _reject_replay(value)


@pytest.mark.parametrize("field", ["gained", "displaced"])
def test_replay_requires_ordered_arm_differences(field: str) -> None:
    value = _mixed_review()
    value["arms"][-1][field].reverse()
    _reject_replay(value)


def _document() -> dict[str, Any]:
    return {
        "version": "manual-review-v1",
        "job_id": "review-test",
        "reviewed_at": "2026-12-01T00:00:00Z",
        "manual_only": True,
        "history": "NOT_EVALUATED",
        "external_ti": "NOT_QUERIED",
        "budget": 5,
        "total": 0,
        "selected_count": 0,
        "omitted_count": 0,
        "observation_count": 0,
        "excluded_peers": 0,
        "snapshot": {
            "state": "MISSING",
            "revision": None,
            "approved_at": None,
            "expires_at": None,
            "outside_count": 0,
        },
        "warnings": ["PRODUCER_COMPLETENESS_UNKNOWN"],
        "arms": [
            {"name": name, "pool": 0, "selected": [], "gained": [], "displaced": []}
            for name in ("RULE", "BEHAVIOR", "IOC", "COMBINED")
        ],
        "items": [],
    }


def test_empty_manual_review_has_no_implicit_external_or_history_verdict() -> None:
    expected = _document()
    private = ReviewDocument.model_validate(dict(expected, pin=None))
    data = private.model_dump_json().encode()
    saved = decode(data, "review-test")
    assert saved.page(1).model_dump(mode="json") == dict(expected, page=1, page_size=20)


def _maximum() -> dict[str, Any]:
    value: dict[str, Any] = dict(
        _document(), pin="f" * 64, total=256, selected_count=5, omitted_count=251
    )
    value["snapshot"].update(
        state="READY",
        revision="approved-1",
        approved_at="2026-11-01T00:00:00Z",
        expires_at="2026-12-02T00:00:00Z",
    )
    peers = sorted(f"2001:db8:ffff:ffff:ffff:ffff:ffff:{i:x}" for i in range(256))
    value["observation_count"] = 2 * len(peers)  # Outbound name and inbound certificate.
    for arm in value["arms"][2:]:
        arm.update(pool=256, selected=peers[:5], gained=peers[:5])
    value["items"] = [
        dict(
            peer=peer,
            rule_score=None,
            behavior_score=None,
            timing=False,
            kinds=["CERT_SHA256", "DOMAIN", "IP"],
            distinct=3,
            priority="IOC",
            reason="DISCOVERY_RESERVED" if i < 2 else "RANKED" if i < 5 else "BUDGET_LIMIT",
        )
        for i, peer in enumerate(peers)
    ]
    return value


def test_all_256_rows_reachable_with_bounded_body_and_fixed_summary() -> None:
    values = _maximum()
    data = ReviewDocument.model_validate(values).model_dump_json().encode()
    assert len(data) <= 262144
    saved = decode(data, "review-test")
    pages = [saved.page(n) for n in range(1, 14)]
    assert all(len(page.model_dump_json().encode()) <= 65536 for page in pages)
    assert all(page.total == 256 and page.selected_count == 5 for page in pages)
    assert [item.model_dump() for page in pages for item in page.items] == values["items"]


@pytest.mark.parametrize("field", ["extra", "rule_score", "behavior_score", "peer", "kinds"])
def test_reject_nonpublic_and_malformed_review_rows(field: str) -> None:
    values = _maximum()
    values["items"][-1][field] = {"peer": "not an IP", "kinds": ["OTHER"]}.get(field, True)
    with pytest.raises(ValueError):
        ReviewDocument.model_validate(values)


@pytest.mark.parametrize(
    ("member", "changes"),
    [
        ("root", {"total": 255, "omitted_count": 250}),
        ("root", {"selected_count": 4}),
        ("root", {"manual_only": 1}),
        ("root", {"pin": None}),
        ("root", {"reviewed_at": "2026-11-31T00:00:00Z"}),
        ("snapshot", {"expires_at": "2026-12-01T00:00:00Z"}),
        ("snapshot", {"state": "MISSING"}),
        ("snapshot", {"outside_count": 257}),
        ("snapshot", {"outside_count": 513}),
        ("item", {"kinds": ["IP", "IP"]}),
        ("item", {"priority": "BOTH"}),
        ("item", {"timing": True}),
        ("item", {"distinct": 0}),
        ("item", {"reason": "BUDGET_LIMIT"}),
        ("item", {"peer": "2001:db8:ffff:ffff:ffff:ffff:ffff:1"}),
        ("arm", {"selected": []}),
        ("arm", {"displaced": ["192.0.2.1"]}),
        ("arm", {"gained": []}),
        ("arm", {"pool": 100}),
        ("arm", {"name": "BEHAVIOR"}),
    ],
)
def test_private_replay_rejects_contradictions(member: str, changes: dict[str, Any]) -> None:
    value = ReviewDocument.model_validate(_maximum()).model_dump(mode="json")
    decode(json.dumps(value, separators=(",", ":")).encode(), "review-test")
    targets = {
        "root": value,
        "snapshot": value["snapshot"],
        "item": value["items"][0],
        "arm": value["arms"][-1],
    }
    targets[member].update(changes)
    with pytest.raises(ValueError):
        decode(json.dumps(value, separators=(",", ":")).encode(), "review-test")


def test_replay_requires_exact_bounded_producer_bytes_and_job_identity() -> None:
    data = ReviewDocument.model_validate(_maximum()).model_dump_json().encode()
    with pytest.raises(ValueError):
        decode(data, "another-job")
    for unexpected in (b'{"total":0,' + data[1:], data + b" " * 262144):
        with pytest.raises(ValueError):
            decode(unexpected, "review-test")


def _saved_hits(scope: ReviewScope, peers: tuple[str, ...]) -> ReviewDocument:
    from tests.test_discovery_scope_input import _START

    # The saved-job fixture predates _produced's approval window.
    data = json.dumps(
        dict(
            version="local-ioc-v1",
            revision="test",
            approved_at="2026-01-01T00:00:00Z",
            expires_at="2026-01-02T00:00:00Z",
            indicators=[dict(kind="IP", value=p, source="test") for p in peers],
        )
    ).encode()
    pin = sha256(data).hexdigest()
    at = _START + timedelta(hours=1)
    matches = match_snapshot(
        tuple(Observation(*row) for row in scope.observations),
        data=data,
        approved_sha256=pin,
        reviewed_at=at,
    )
    return decode(_assemble("review-test", scope, matches, pin, at), "review-test")


def _tied_review(peers: tuple[str, ...], policy: str) -> ReviewDocument:
    from tests.test_discovery_scope_input import _saved, _series

    rows = [row for peer in peers for row in _series(peer)]
    saved = _saved_hits(review_scope(_saved(rows, c2_policy_version=policy)), peers)
    assert len(saved.items) == len(peers) and {row.rule_score for row in saved.items} == {40}
    # Legacy retains the original literal; service-v1 saves canonical rules.
    literals = peers if policy == "legacy" else tuple(str(ip_address(p)) for p in peers)
    expected = [str(ip_address(peer)) for peer in sorted(literals)[:5]]
    assert all(arm.selected == expected for arm in saved.arms)
    return saved


@pytest.mark.parametrize("policy", ["legacy", "service-v1"])
@pytest.mark.parametrize(
    ("peers", "slot"),
    [
        (("198.51.100.1", "2001:0db8::1"), 0),
        (("2001:0db8::6", "2001:db8::1", *(f"203.0.113.{n}" for n in range(1, 5))), 1),
        (("2001:db8::6", "2001:db8::1", *(f"203.0.113.{n}" for n in range(1, 5))), 1),
        (("2001:db8::1", "3fff::1"), 0),
    ],
    ids=["ipv4-first", "padded-ipv6-first", "ipv6-first", "ipv6-prefixes"],
)
def test_equal_rule_scores_respect_fixed_literal_prefixes(
    policy: str, peers: tuple[str, ...], slot: int
) -> None:
    saved = _tied_review(peers, policy)
    value = saved.model_dump(mode="json")
    for arm in value["arms"]:
        selected = arm["selected"]
        selected[slot], selected[slot + 1] = selected[slot + 1], selected[slot]
    _reject_replay(value)


def test_hidden_score_must_clear_an_omitted_ipv6_rule_at_the_cutoff() -> None:
    leaders = tuple((f"198.51.100.{n}", 80) for n in range(1, 5))
    hidden, omitted = "203.0.113.1", "2001:db8::1"
    value = _scored_review((*leaders, (hidden, 80), (omitted, 79)), (), hidden=(hidden,))
    assert all(arm["selected"][-1] == hidden for arm in value["arms"])
    (loser,) = [row for row in value["items"] if row["peer"] == omitted]
    assert loser["reason"] == "BUDGET_LIMIT"
    loser["rule_score"] = 80
    _reject_replay(value)


@pytest.mark.parametrize("hidden", [False, True])
def test_one_zero_rule_literal_must_fit_between_both_ranked_additions(hidden: bool) -> None:
    first, second, rule = (f"2001:db8::{i}" for i in (1, 2, 3))
    additions = (_BEHAVIOR, _IOC, first, second)
    value = _scored_review(((rule, 0),), additions, hidden=(rule,) if hidden else ())
    for arm in value["arms"][1:]:
        assert arm["selected"] == [*additions, rule]
        # Padding can put ::3 before both, but not between ::1 and ::2.
        arm["selected"][-2:] = [rule, second]
    _reject_replay(value)


@pytest.mark.parametrize(
    ("first", "literal", "second"),
    [
        ("2001:db8::a9", "2001:db8::aB", "2001:db8::aa"),
        ("2001:db8::192", "2001:db8::192.0.2.1", "2001:db8::1920"),
        ("2001:db8:0:9fff::", "2001:db8:0::c", "2001:db8:0:a::"),
    ],
    ids=["mixed-case", "dotted-tail", "partial-compression"],
)
def test_ranked_additions_can_bracket_a_private_rule_spelling(
    first: str, literal: str, second: str
) -> None:
    rule = str(ip_address(literal))
    assert first < literal < second < rule
    value = _scored_review(((literal, 0),), (_BEHAVIOR, _IOC, first, second))
    for arm in value["arms"][1:]:
        assert arm["selected"] == [_BEHAVIOR, _IOC, first, rule, second]


@pytest.mark.parametrize(
    ("ports", "warnings"),
    [
        ((8443,), {"INSUFFICIENT_STREAM_SAMPLES"}),
        ((53,), {"COMMON_SERVICES_EXCLUDED"}),
        ((53, 8443), {"COMMON_SERVICES_EXCLUDED", "INSUFFICIENT_STREAM_SAMPLES"}),
    ],
    ids=["short", "common", "disjoint"],
)
def test_rejected_streams_cannot_spend_the_timing_cohorts_rows(
    ports: tuple[int, ...], warnings: set[str]
) -> None:
    from tests.test_discovery_scope_input import _cohort, _saved

    def produce(count: int) -> ReviewDocument:
        rows = _cohort()[:65]
        # Keep the eight peers fixed; only the winner has extra streams.
        rows[64:] = [dict(rows[64], destination_port=p) for p in ports[:count]]
        source = _saved(rows, c2_policy_version="service-v1", minimum_candidate_score=100)
        saved = _produced(review_scope(source), None)
        assert saved.observation_count == 64 + count
        assert len(saved.items) == 1 and saved.items[0].timing
        return saved

    neighbor = produce(len(ports) - 1)
    saved = produce(len(ports))
    assert warnings <= set(saved.warnings) and not warnings <= set(neighbor.warnings)
    value = saved.model_dump(mode="json")
    value["observation_count"] = neighbor.observation_count
    _reject_replay(value)


def test_both_rejected_streams_can_also_supply_ioc_hits() -> None:
    from tests.test_discovery_scope_input import _row, _saved

    peers = ("198.51.100.1", "198.51.100.2")
    rows = [_row(peers[0], destination_port=53), _row(peers[1])]
    saved = _saved_hits(review_scope(_saved(rows)), peers)
    assert {"COMMON_SERVICES_EXCLUDED", "INSUFFICIENT_STREAM_SAMPLES"} <= set(saved.warnings)
    assert saved.observation_count == 2
    assert [row.kinds for row in saved.items] == [["IP"], ["IP"]]


@pytest.mark.parametrize("field", ["observation_count", "excluded_peers"])
def test_feature_warning_proves_a_real_cohort_even_without_winners(field: str) -> None:
    from tests.test_discovery_scope_input import _saved, _series

    rows = [dict(r, packet_count=2) for i in range(8) for r in _series(f"198.51.100.{i + 1}")]
    saved = _produced(review_scope(_saved(rows, minimum_candidate_score=100)), None)
    assert saved.observation_count == 64 and not saved.items
    assert "INSUFFICIENT_FEATURE_COHORT" in saved.warnings
    assert "AGGREGATED_FLOW_TIMING_UNAVAILABLE" in saved.warnings
    value = saved.model_dump(mode="json")
    value[field] = 63 if field == "observation_count" else 249
    _reject_replay(value)


@pytest.mark.parametrize("with_cohort", [False, True])
def test_small_service_needs_a_separate_profile_but_not_a_separate_peer(with_cohort: bool) -> None:
    from tests.test_discovery_scope_input import _cohort, _saved

    rows = _cohort()
    base = rows[:64] if with_cohort else []
    extra = [dict(row, packet_count=2) for row in rows[64:72]]

    def produce(count: int) -> ReviewDocument:
        source = _saved(base + extra[:count], minimum_candidate_score=100)
        return _produced(review_scope(source), None)

    neighbor, saved = produce(7), produce(8)
    assert saved.observation_count == len(base) + 8 and bool(saved.items) == with_cohort
    assert "INSUFFICIENT_STREAM_SAMPLES" in neighbor.warnings
    assert "INSUFFICIENT_SERVICE_COHORT" not in neighbor.warnings
    assert "INSUFFICIENT_SERVICE_COHORT" in saved.warnings
    assert "AGGREGATED_FLOW_TIMING_UNAVAILABLE" in saved.warnings
    value = saved.model_dump(mode="json")
    value["observation_count"] = neighbor.observation_count
    _reject_replay(value)


@pytest.mark.parametrize(
    "codes",
    [
        ("CAPTURE_CLOCK_UNOBSERVED",),
        ("INSUFFICIENT_DISTINCT_TIMESTAMPS",),
        ("AGGREGATED_FLOW_TIMING_UNAVAILABLE",),
        ("INSUFFICIENT_DISTINCT_TIMESTAMPS", "AGGREGATED_FLOW_TIMING_UNAVAILABLE"),
    ],
    ids=["unobserved", "packet", "aggregate", "packet-and-aggregate"],
)
def test_profile_warnings_alone_prove_eligible_streams(codes: tuple[str, ...]) -> None:
    from tests.test_discovery_scope_input import _START, _saved, _series

    rows: list[dict[str, Any]] = []
    if "INSUFFICIENT_DISTINCT_TIMESTAMPS" in codes or "CAPTURE_CLOCK_UNOBSERVED" in codes:
        rows.extend(dict(r, timestamp=_START) for r in _series())
    if "AGGREGATED_FLOW_TIMING_UNAVAILABLE" in codes:
        rows.extend(dict(r, destination_port=8443, packet_count=2) for r in _series())
    saved = _produced(review_scope(_saved(rows, minimum_candidate_score=100)), None)
    assert set(codes) <= set(saved.warnings) and saved.observation_count == 8 * len(codes)
    # These eligible profiles each belong to a one-peer service. The isolated
    # warning set cannot silently turn a small service into a full cohort.
    assert "INSUFFICIENT_SERVICE_COHORT" in saved.warnings
    value = saved.model_dump(mode="json")
    value["warnings"] = sorted((*codes, "PRODUCER_COMPLETENESS_UNKNOWN"))
    _reject_replay(value)
    value["observation_count"] -= 1
    _reject_replay(value)
    value["warnings"] = sorted((*value["warnings"], "INSUFFICIENT_SERVICE_COHORT"))
    _reject_replay(value)
    value["observation_count"] += 1
    decode(json.dumps(value, separators=(",", ":")).encode(), "review-test")
    assert decode(saved.model_dump_json().encode(), "review-test") == saved


@pytest.mark.parametrize(
    "warning", ["AGGREGATED_FLOW_TIMING_UNAVAILABLE", "INSUFFICIENT_DISTINCT_TIMESTAMPS"]
)
def test_untimed_profile_cannot_supply_a_recurrence_baseline(warning: str) -> None:
    from tests.test_discovery_scope_input import _START, _cohort, _saved

    rows = _cohort()[:72]
    count = 2 if warning == "AGGREGATED_FLOW_TIMING_UNAVAILABLE" else 1
    rows[64:] = [dict(row, packet_count=count, timestamp=_START) for row in rows[64:]]
    saved = _produced(review_scope(_saved(rows, minimum_candidate_score=100)), None)
    assert saved.items[0].timing and warning in saved.warnings
    value = saved.model_dump(mode="json")
    value["warnings"].remove("INSUFFICIENT_SERVICE_COHORT")
    value["observation_count"] -= 1
    _reject_replay(value)


def test_packet_and_aggregate_profiles_cannot_share_one_feature_cohort() -> None:
    from tests.test_discovery_scope_input import _START, _saved, _series

    rows = [dict(r, packet_count=2) for i in range(8) for r in _series(f"198.51.100.{i + 1}")]
    rows.extend(dict(r, timestamp=_START, destination_port=8443) for r in _series("198.51.100.1"))
    saved = _produced(review_scope(_saved(rows, minimum_candidate_score=100)), None)
    assert saved.observation_count == 72 and not saved.items
    assert {
        "AGGREGATED_FLOW_TIMING_UNAVAILABLE",
        "INSUFFICIENT_DISTINCT_TIMESTAMPS",
        "INSUFFICIENT_FEATURE_COHORT",
    } <= set(saved.warnings)
    value = saved.model_dump(mode="json")
    value["warnings"].remove("INSUFFICIENT_SERVICE_COHORT")
    value["observation_count"] -= 1
    _reject_replay(value)


def test_trusted_warning_requires_a_fully_excluded_peer_but_not_the_converse() -> None:
    from tests.test_discovery_scope_input import _PEER, _entry, _row, _saved

    def produce(kind: str, value: str) -> ReviewDocument:
        source = _saved([_row(domain="one.example.test")], allowlist=[_entry(kind, value)])
        saved = _saved_hits(review_scope(source), (_PEER,))
        assert (saved.excluded_peers, saved.observation_count, saved.total) == (1, 0, 0)
        return saved

    by_row = produce("DOMAIN_SUFFIX", "example.test")
    assert "TRUSTED_PEERS_EXCLUDED" not in by_row.warnings
    trusted = produce("IP", _PEER)
    assert "TRUSTED_PEERS_EXCLUDED" in trusted.warnings
    value = trusted.model_dump(mode="json")
    value["excluded_peers"] = 0
    _reject_replay(value)
    assert decode(trusted.model_dump_json().encode(), "review-test") == trusted


def _saved_coverage(rows: list[dict[str, Any]], *keys: tuple[str, str]) -> ReviewDocument:
    from tests.test_discovery_scope_input import _START, _saved

    scope = review_scope(_saved(rows))
    data = json.dumps(
        dict(
            version="local-ioc-v1",
            revision="coverage",
            approved_at="2026-01-01T00:00:00Z",
            expires_at="2026-01-02T00:00:00Z",
            indicators=[dict(kind=k, value=v, source="test") for k, v in keys],
        )
    ).encode()
    pin = sha256(data).hexdigest()
    at = _START + timedelta(hours=1)
    matches = match_snapshot(
        tuple(Observation(*row) for row in scope.observations),
        data=data,
        approved_sha256=pin,
        reviewed_at=at,
    )
    return decode(_assemble("review-test", scope, matches, pin, at), "review-test")


def _certificate(peer: str, digest: str, port: int = 443) -> dict[str, Any]:
    from tests.test_discovery_scope_input import _HOST, _row

    return _row(
        _HOST,
        source_ip=peer,
        source_port=port,
        destination_port=41000,
        direction="INBOUND",
        certificate_fingerprint=digest,
    )


def _assert_row_floor(saved: ReviewDocument, *isolated: str) -> None:
    original = saved.model_dump_json().encode()
    value = saved.model_dump(mode="json")
    value["observation_count"] -= 1
    _reject_replay(value)
    for warning in isolated:
        assert warning in saved.warnings
        value = saved.model_dump(mode="json")
        value["warnings"] = sorted((warning, "PRODUCER_COMPLETENESS_UNKNOWN"))
        if warning in {_AGGREGATE_PROFILE, _DEFICIENT_PACKET, "CAPTURE_CLOCK_UNOBSERVED"}:
            _reject_replay(value)
            _reject_replay({**value, "observation_count": saved.observation_count - 1})
            assert _SMALL_SERVICE in saved.warnings
            value["warnings"] = sorted((*value["warnings"], _SMALL_SERVICE))
        decode(json.dumps(value, separators=(",", ":")).encode(), "review-test")
        value["observation_count"] -= 1
        _reject_replay(value)
    assert decode(original, "review-test") == saved


def test_profile_warnings_require_outbound_samples_beside_an_inbound_certificate() -> None:
    from tests.test_discovery_scope_input import _PEER, _series

    cert = "ab" * 32
    outbound = [dict(row, packet_count=2) for row in _series()]
    ip_only = _saved_coverage(outbound, ("IP", _PEER))
    assert ip_only.observation_count == 8 and ip_only.items[0].kinds == ["IP"]
    saved = _saved_coverage([*outbound, _certificate(_PEER, cert)], ("CERT_SHA256", cert))
    assert saved.observation_count == 9 and saved.snapshot.outside_count == 0
    assert [(row.kinds, row.behavior_score) for row in saved.items] == [(["CERT_SHA256"], None)]
    _assert_row_floor(
        saved,
        "AGGREGATED_FLOW_TIMING_UNAVAILABLE",
        "CAPTURE_CLOCK_UNOBSERVED",
        "INSUFFICIENT_SERVICE_COHORT",
    )


@pytest.mark.parametrize("kinds", ["domains", "certificates", "mixed", "shared"])
def test_common_service_needs_a_row_apart_from_every_direct_label(kinds: str) -> None:
    from tests.test_discovery_scope_input import _PEER, _row

    name, other = "one.example.test", "two.example.test"
    cert, second = "ab" * 32, "cd" * 32
    keys = (("DOMAIN", name), ("DOMAIN", other), ("CERT_SHA256", cert), ("CERT_SHA256", second))
    labels = {
        "domains": [_row(domain=name), _row(domain=other)],
        "certificates": [_certificate(_PEER, cert), _certificate(_PEER, second)],
        "mixed": [_row(domain=name), _certificate(_PEER, cert)],
        "shared": [_row(domain=name), _row("198.51.100.2", domain=name)],
    }[kinds]
    short = _saved_coverage(labels, *keys)
    assert short.observation_count == 2 and "INSUFFICIENT_STREAM_SAMPLES" in short.warnings
    assert "COMMON_SERVICES_EXCLUDED" not in short.warnings
    common = _row(destination_port=53)
    saved = _saved_coverage([common, *labels], *keys)
    assert saved.observation_count == 3 and saved.items == short.items
    assert sum(row.distinct for row in saved.items) == 2
    assert "INSUFFICIENT_STREAM_SAMPLES" in saved.warnings
    _assert_row_floor(saved, "COMMON_SERVICES_EXCLUDED")


@pytest.mark.parametrize("common", [False, True])
def test_one_profile_cannot_cover_outbound_labels_for_two_peers(common: bool) -> None:
    from tests.test_discovery_scope_input import _PEER, _row

    second, third = "198.51.100.2", "198.51.100.3"
    names = ("one.example.test", "two.example.test")
    cert = "ab" * 32
    keys = [("DOMAIN", name) for name in names] + [("CERT_SHA256", cert), ("IP", _PEER)]
    rows = [_row() for _ in range(6)]
    for peer in (_PEER, second):
        rows.extend(_row(peer, domain=name) for name in names)
        rows.append(_certificate(peer, cert))
    if common:
        # A third peer's only observation doubles as its IP hit and the common row.
        rows.append(_row(third, destination_port=123))
        keys.append(("IP", third))
    saved = _saved_coverage(rows, *keys)
    assert saved.observation_count == 12 + int(common)
    assert {row.peer: row.distinct for row in saved.items} == {
        _PEER: 4,
        second: 3,
        **({third: 1} if common else {}),
    }
    assert "INSUFFICIENT_STREAM_SAMPLES" in saved.warnings
    assert "INSUFFICIENT_DISTINCT_TIMESTAMPS" in saved.warnings
    assert ("COMMON_SERVICES_EXCLUDED" in saved.warnings) is common
    _assert_row_floor(saved, "INSUFFICIENT_DISTINCT_TIMESTAMPS")


def test_short_inbound_stream_can_supply_the_only_certificate_and_ip_match() -> None:
    from tests.test_discovery_scope_input import _PEER, _row, _series

    name, cert = "one.example.test", "ab" * 32
    inbound = _certificate(_PEER, cert, port=8443)
    keys = (("CERT_SHA256", cert), ("DOMAIN", name), ("IP", _PEER))
    short = _saved_coverage([inbound], *keys)
    assert short.observation_count == 1 and short.items[0].kinds == ["CERT_SHA256", "IP"]
    assert "INSUFFICIENT_STREAM_SAMPLES" in short.warnings
    common = _row(destination_port=53, domain=name)
    ip = _saved_coverage([common], *keys)
    assert ip.observation_count == 1 and ip.items[0].kinds == ["IP"]
    assert "COMMON_SERVICES_EXCLUDED" in ip.warnings
    outbound = [dict(row, domain=name) for row in _series()]
    combined = _saved_coverage([*outbound, inbound, common], *keys)
    assert combined.observation_count == 10 and combined.items[0].distinct == 3
    assert {
        "COMMON_SERVICES_EXCLUDED",
        "INSUFFICIENT_STREAM_SAMPLES",
        "INSUFFICIENT_SERVICE_COHORT",
    } <= set(combined.warnings)
    _assert_row_floor(combined)


def test_repeated_peer_profiles_can_both_supply_distinct_domains() -> None:
    from tests.test_discovery_scope_input import _row

    names = tuple(f"n{i}.example.test" for i in range(16))
    packet = [_row(domain=name) for name in names[:8]]
    aggregate = [_row(domain=name, destination_port=8443, packet_count=2) for name in names[8:]]
    saved = _saved_coverage([*packet, *aggregate], *(("DOMAIN", name) for name in names))
    assert saved.observation_count == 16 and saved.items[0].distinct == 16
    assert saved.total == 1 and saved.items[0].behavior_score is None
    assert {
        "AGGREGATED_FLOW_TIMING_UNAVAILABLE",
        "INSUFFICIENT_DISTINCT_TIMESTAMPS",
    } <= set(saved.warnings)


def test_warning_only_profile_respects_the_shared_domain_capacity() -> None:
    from tests.test_discovery_scope_input import _PEER, _row, _series

    other, name = "198.51.100.2", "one.example.test"
    certs = tuple(f"{n:064x}" for n in range(2046))
    keys = [("IP", other), ("DOMAIN", name), *(("CERT_SHA256", c) for c in certs)]
    rows = [dict(row, domain=name, packet_count=2) for row in _series()]
    rows.extend(_certificate(_PEER, c) for c in certs[:2])
    rows.extend(_certificate(other, c) for c in certs)
    rows.append(_row(destination_port=53))
    saved = _saved_coverage(rows, *keys)
    assert "AGGREGATED_FLOW_TIMING_UNAVAILABLE" in saved.warnings
    assert "COMMON_SERVICES_EXCLUDED" in saved.warnings
    assert all(row.behavior_score is None for row in saved.items)
    assert {row.peer: row.distinct for row in saved.items} == {_PEER: 3, other: 2047}
    # Just one key can be a domain. Both shared certificates need a row at
    # each peer; one of those inbound rows also accounts for the short stream.
    assert saved.observation_count == 8 + 2 + len(certs) + 1
    _assert_row_floor(saved)


@pytest.mark.parametrize("mixed", [False, True], ids=["fully-excluded", "same-peer-retained"])
def test_suppression_requires_a_raw_peer_and_an_unretained_row(mixed: bool) -> None:
    from tests.test_discovery_scope_input import _reset_row, _row, _saved

    sibling = _row(destination_port=8443, payload_length=8) if mixed else _reset_row(4, 8443)
    source = _saved([_reset_row(40), sibling], c2_policy_version="service-v1")
    saved = _produced(review_scope(source), None)
    assert "SUPPRESSED_CONTROL_OR_RETRY_ROWS" in saved.warnings
    assert (saved.observation_count, saved.excluded_peers) == ((1, 0) if mixed else (0, 1))
    value = saved.model_dump(mode="json")
    if mixed:
        value["observation_count"] = 8192
    else:
        value["excluded_peers"] = 0
    _reject_replay(value)
    assert decode(saved.model_dump_json().encode(), "review-test") == saved


@pytest.mark.parametrize(
    ("count", "excluded", "suppressed"),
    [(0, 0, False), (8192, 0, False), (8191, 0, True), (8191, 1, True)],
    ids=["empty", "full", "shared-peer", "shared-exclusion"],
)
def test_suppression_can_share_the_last_raw_slot_with_an_exclusion(
    count: int, excluded: int, suppressed: bool
) -> None:
    warnings: tuple[str, ...] = ("PRODUCER_COMPLETENESS_UNKNOWN",)
    if suppressed:
        warnings += ("SUPPRESSED_CONTROL_OR_RETRY_ROWS",)
    observations = (("192.0.2.1", _AT, None, None),) * count
    saved = _produced(ReviewScope((), (), observations, warnings, excluded), None)
    assert (saved.observation_count, saved.excluded_peers) == (count, excluded)
    assert saved.warnings == list(warnings)


def test_suppression_does_not_cancel_a_trusted_peer_exclusion() -> None:
    from tests.test_discovery_scope_input import _PEER, _entry, _reset_row, _row, _saved

    rows = [_reset_row(40), _row(destination_port=8443, payload_length=8)]
    source = _saved(rows, allowlist=[_entry("IP", _PEER)], c2_policy_version="service-v1")
    saved = _produced(review_scope(source), None)
    assert {"SUPPRESSED_CONTROL_OR_RETRY_ROWS", "TRUSTED_PEERS_EXCLUDED"} <= set(saved.warnings)
    assert (saved.observation_count, saved.excluded_peers) == (0, 1)
    value = saved.model_dump(mode="json")
    value.update(observation_count=1, excluded_peers=0)
    _reject_replay(value)


def _window_review(
    scope: ReviewScope, approved: datetime, reviewed: datetime, *keys: tuple[str, str]
) -> ReviewDocument:
    data = json.dumps(
        dict(
            version="local-ioc-v1",
            revision="window",
            approved_at=approved.isoformat().replace("+00:00", "Z"),
            expires_at="2026-01-02T00:00:00Z",
            indicators=[dict(kind=k, value=v, source="test") for k, v in keys],
        )
    ).encode()
    pin = sha256(data).hexdigest()
    matches = match_snapshot(
        tuple(Observation(*row) for row in scope.observations),
        data=data,
        approved_sha256=pin,
        reviewed_at=reviewed,
    )
    return decode(_assemble("review-test", scope, matches, pin, reviewed), "review-test")


@pytest.mark.parametrize(
    ("outside", "fraction"),
    [(0, None), (55, None), (55, "approved_at"), (55, "reviewed_at"), (64, None)],
    ids=["none", "one-short", "fractional-start", "fractional-end", "no-room-for-ip"],
)
def test_singleton_window_requires_seven_outside_instants_per_timing_peer(
    outside: int, fraction: str | None
) -> None:
    from tests.test_discovery_scope_input import _PEER, _cohort, _saved

    rows = _cohort()[:64]
    at = max(row["timestamp"] for row in rows)
    shift = at - rows[-1]["timestamp"]
    for row in rows:
        if row["destination_ip"] == _PEER:
            row["timestamp"] += shift
    scope = review_scope(_saved(rows, c2_policy_version="service-v1"))
    saved = _window_review(scope, at, at, ("IP", _PEER))
    assert saved.snapshot.approved_at == saved.reviewed_at == "2026-01-01T00:45:31Z"
    assert (saved.observation_count, saved.snapshot.outside_count) == (64, 56)
    assert [(item.priority, item.timing) for item in saved.items] == [("BOTH", True)]
    value = saved.model_dump(mode="json")
    if fraction:
        target = value if fraction == "reviewed_at" else value["snapshot"]
        target[fraction] = saved.reviewed_at.replace("Z", ".000000Z")
        decode(json.dumps(value, separators=(",", ":")).encode(), "review-test")
    value["snapshot"]["outside_count"] = outside
    _reject_replay(value)
    assert decode(saved.model_dump_json().encode(), "review-test") == saved


def test_timing_window_counts_both_microsecond_endpoints_across_a_second() -> None:
    from tests.test_discovery_scope_input import _PEER, _START, _cohort, _saved

    rows = _cohort()[:64]
    end = _START + timedelta(seconds=1)
    start = end - timedelta(microseconds=1)
    for i in range(0, len(rows), 8):
        rows[i]["timestamp"], rows[i + 1]["timestamp"] = start, end
    scope = review_scope(_saved(rows, c2_policy_version="service-v1"))
    saved = _window_review(scope, start, end, ("IP", _PEER))
    assert (saved.observation_count, saved.snapshot.outside_count) == (64, 48)
    assert saved.items[0].timing and saved.items[0].priority == "BOTH"
    value = saved.model_dump(mode="json")
    value["snapshot"]["outside_count"] = 47
    _reject_replay(value)


@pytest.mark.parametrize(("ticks", "outside"), [(3, 40), (6, 16), (7, 8), (8, 0)])
def test_timing_window_only_needs_space_for_eight_ticks_per_profile(
    ticks: int, outside: int
) -> None:
    # The ninth packet profile has one instant. The other eight supply the
    # recurrence baseline, even though only one winner reports timing.
    peers = tuple(f"192.0.2.{n}" for n in range(1, 10))
    measured = tuple(
        (peer, _AT + timedelta(microseconds=i), None, None) for peer in peers[:8] for i in range(8)
    )
    scope = ReviewScope(
        rules=((peers[0], 42),),
        behavior=tuple((peer, 49, peer == peers[0]) for peer in peers),
        observations=measured + ((peers[-1], _AT, None, None),) * 8,
        warnings=(_DEFICIENT_PACKET, "PRODUCER_COMPLETENESS_UNKNOWN"),
        excluded=0,
    )
    saved = _produced(scope, (peers[-1],), _AT + timedelta(microseconds=ticks - 1))
    assert saved.snapshot.outside_count == outside
    assert [row.priority for row in saved.items if row.timing] == ["BEHAVIOR"]
    if ticks < 8:
        _reject_missing_warning(saved, _DEFICIENT_PACKET)
    value = saved.model_dump(mode="json")
    earlier = _AT + timedelta(microseconds=ticks - 2)
    value["reviewed_at"] = earlier.isoformat().replace("+00:00", "Z")
    _reject_replay(value)


@pytest.mark.parametrize("ticks", [3, 6, 7, 8])
def test_measured_support_includes_winners_without_a_timing_score(ticks: int) -> None:
    peers = tuple(f"192.0.2.{n}" for n in range(1, 10))
    scope = ReviewScope(
        rules=((peers[0], 42),),
        behavior=tuple((peer, 49, peer == peers[0]) for peer in peers),
        observations=tuple(
            (peer, _AT + timedelta(microseconds=i), None, None) for peer in peers for i in range(8)
        ),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    saved = _produced(scope, (peers[-1],), _AT + timedelta(microseconds=ticks - 1))
    assert sum(row.timing for row in saved.items) == 1
    assert saved.snapshot.outside_count == 9 * (8 - ticks)
    if ticks < 8:
        _reject_detached_outside(saved, 8 * (8 - ticks))


def test_timing_window_charges_each_timing_hit_even_beyond_the_minimum_cohort() -> None:
    peers = tuple(f"192.0.2.{n}" for n in range(1, 10))
    scope = ReviewScope(
        rules=(),
        behavior=tuple((peer, 49, True) for peer in peers),
        observations=_cohort_observations(peers),
        warnings=("PRODUCER_COMPLETENESS_UNKNOWN",),
        excluded=0,
    )
    saved = _produced(scope, (peers[0],))
    assert saved.snapshot.outside_count == 63 and saved.omitted_count == 4
    value = saved.model_dump(mode="json")
    value["snapshot"]["outside_count"] = 62
    _reject_replay(value)


def test_timing_window_does_not_require_a_match_or_measure_nonready_snapshots() -> None:
    from tests.test_discovery_scope_input import _PEER, _START, _cohort, _saved

    scope = review_scope(_saved(_cohort()[:64], c2_policy_version="service-v1"))
    at = _START + timedelta(microseconds=1)
    unmatched = _window_review(scope, at, at, ("IP", _PEER))
    assert unmatched.snapshot.outside_count == unmatched.observation_count == 64
    assert unmatched.items[0].timing and unmatched.items[0].priority == "BEHAVIOR"
    for state, saved in (
        ("READY", _saved_hits(scope, (_PEER,))),
        ("FUTURE", _produced(scope, (_PEER,), _START)),
        ("MISSING", _produced(scope, None)),
        ("EXPIRED", _produced(scope, (_PEER,), _AT.replace(day=3))),
    ):
        assert (saved.snapshot.state, saved.snapshot.outside_count) == (state, 0)
        assert saved.items[0].timing


def test_singleton_window_accepts_an_untimed_cohort_entirely_inside() -> None:
    from tests.test_discovery_scope_input import _PEER, _START, _cohort, _saved

    rows = [dict(row, timestamp=_START) for row in _cohort()[:64]]
    scope = review_scope(_saved(rows, c2_policy_version="service-v1"))
    saved = _window_review(scope, _START, _START, ("IP", _PEER))
    assert (saved.observation_count, saved.snapshot.outside_count) == (64, 0)
    assert "INSUFFICIENT_DISTINCT_TIMESTAMPS" in saved.warnings
    assert saved.items and not any(item.timing for item in saved.items)


@pytest.mark.parametrize("target", ["203.0.113.31", "198.51.100.1"], ids=["hit", "reference"])
def test_timing_labels_can_share_a_singleton_tick_across_peers_but_not_within_one(
    target: str,
) -> None:
    from tests.test_discovery_scope_input import _START, _cohort, _row, _saved

    first, second = "one.example.test", "two.example.test"

    def produce(shared: bool) -> ReviewDocument:
        rows = _cohort()[:64]
        for row in rows:
            if row["timestamp"] != _START:
                continue
            if row["destination_ip"] == target:
                row["domain"] = first
            elif not shared and row["destination_ip"] == "198.51.100.2":
                row["domain"] = second
        if shared:
            rows.append(_row(target, domain=second))
        scope = review_scope(_saved(rows, c2_policy_version="service-v1"))
        saved = _window_review(scope, _START, _START, ("DOMAIN", first), ("DOMAIN", second))
        assert sum(item.timing for item in saved.items) == 1
        assert saved.snapshot.outside_count == 56
        return saved

    split = produce(False)
    assert split.observation_count == 64 and sum(bool(item.kinds) for item in split.items) == 2
    shared = produce(True)
    assert shared.observation_count == 65
    assert [(item.peer, item.distinct) for item in shared.items if item.kinds] == [(target, 2)]
    _assert_row_floor(shared)


_WINDOW_END = datetime(2026, 1, 1, 1, tzinfo=UTC)
_WINDOW_PEERS = tuple(f"203.0.113.{i}" for i in range(1, 10))
_WINDOW_KEYS = tuple(("DOMAIN", f"label{i}.example.test") for i in range(9))


def _window_packet(peer: str, offset: int, size: int, label: int | None) -> dict[str, Any]:
    return dict(
        sensor_id="window",
        timestamp=_WINDOW_END + timedelta(seconds=offset),
        source_ip="10.0.0.1",
        destination_ip=peer,
        source_port=41000,
        destination_port=443,
        protocol="TCP",
        direction="OUTBOUND",
        total_bytes=size,
        domain=None if label is None else _WINDOW_KEYS[label][1],
    )


def _window_cohort() -> list[dict[str, Any]]:
    rows = []
    for i, peer in enumerate(_WINDOW_PEERS[:8]):
        times = [-28, -27, -26, -25, -21, -14, -7, 0] if i else list(range(-28, 1, 4))
        sizes = [100, 100, 100, 100, 400, 700, 700, 700] if i else [300] * 8
        for offset, size in zip(times, sizes, strict=True):
            rows.append(_window_packet(peer, offset, size, None if offset else 0))
    return rows


def _window_scope(rows: list[dict[str, Any]]) -> ReviewScope:
    from c2hunter_analysis.behavior_discovery import BehaviorScope, prepare_behavior_scope
    from c2hunter_analysis.domain import AnalysisContext, Flow

    from c2hunter_controller._discovery_scope import _behavior, _observation

    context = AnalysisContext(
        "window",
        _WINDOW_END - timedelta(minutes=1),
        _WINDOW_END,
        [Flow(**row) for row in rows],
        parameters={"c2_policy_version": "service-v1"},
    )
    scope = prepare_behavior_scope(context, multistream=True)
    assert isinstance(scope, BehaviorScope)
    ranked = scope.rank()
    observations = tuple(
        _observation(peer, flow) for peer, group in scope.grouped.items() for flow in group
    )
    assert len(observations) == len(rows)
    return ReviewScope(
        rules=(),
        behavior=_behavior(ranked, set(scope.grouped)),
        observations=observations,
        warnings=tuple(sorted({*ranked.warnings, "PRODUCER_COMPLETENESS_UNKNOWN"})),
        excluded=0,
    )


def _window_aggregate_rows() -> list[dict[str, Any]]:
    rows = _window_cohort()
    rows.extend(_window_packet(peer, 0, 700, 1) for peer in _WINDOW_PEERS[1:8])
    rows.extend(
        dict(_window_packet(_WINDOW_PEERS[0], 0, 360, 1), destination_port=8443, packet_count=2)
        for _ in range(8)
    )
    return rows


@pytest.mark.parametrize("count", range(71, 79))
def test_joint_window_aggregate_can_supply_only_one_peers_second_domain(count: int) -> None:
    rows = _window_aggregate_rows()
    saved = _window_review(_window_scope(rows), _WINDOW_END, _WINDOW_END, *_WINDOW_KEYS[:2])
    assert saved.snapshot.state == "READY" and saved.snapshot.approved_at == saved.reviewed_at
    assert (saved.observation_count, saved.snapshot.outside_count) == (79, 56)
    assert "AGGREGATED_FLOW_TIMING_UNAVAILABLE" in saved.warnings
    assert sum(row.timing for row in saved.items) == 1
    assert len(saved.items) == 8 and all(
        row.kinds == ["DOMAIN"] and row.distinct == 2 for row in saved.items
    )
    original = saved.model_dump_json().encode()
    page = saved.page(1)
    assert page.observation_count == 79 and page.items == saved.items
    altered = saved.model_copy(update={"observation_count": count})
    with pytest.raises(ValueError, match="^REVIEW_INVALID$"):
        decode(altered.model_dump_json().encode(), saved.job_id)
    assert decode(original, saved.job_id).page(1) == page


def _window_two_tick_rows(start: datetime) -> list[dict[str, Any]]:
    rows = _window_cohort()
    for row in rows[6::8]:
        row.update(timestamp=start, domain=_WINDOW_KEYS[1][1])
    rows.extend(_window_packet(peer, 0, 700, 2) for peer in _WINDOW_PEERS[1:8])
    rows.extend(
        dict(_window_packet(_WINDOW_PEERS[0], 0, 360, 2 + i % 3), destination_port=8443)
        for i in range(8)
    )
    rows.append(_window_packet(_WINDOW_PEERS[8], 0, 300, None))
    return rows


@pytest.mark.parametrize("mixed", [False, True])
def test_joint_window_two_ticks_do_not_extend_to_a_ninth_reference(mixed: bool) -> None:
    start = _WINDOW_END - timedelta(microseconds=1)
    rows = _window_two_tick_rows(start)
    keys = [*_WINDOW_KEYS[:5], ("IP", _WINDOW_PEERS[8])]
    if mixed:
        cert, common = "cd" * 32, "203.0.113.10"
        rows.append(dict(_window_packet(common, 0, 300, None), destination_port=53))
        rows.append(
            dict(
                _window_packet(_WINDOW_PEERS[1], 0, 300, None),
                source_ip=_WINDOW_PEERS[1],
                source_port=8443,
                destination_ip="10.0.0.1",
                destination_port=41000,
                direction="INBOUND",
                certificate_fingerprint=cert,
            )
        )
        keys.extend([("IP", common), ("CERT_SHA256", cert)])
    saved = _window_review(_window_scope(rows), start, _WINDOW_END, *keys)
    assert saved.snapshot.outside_count == 48
    assert {"INSUFFICIENT_DISTINCT_TIMESTAMPS", "INSUFFICIENT_STREAM_SAMPLES"} <= set(
        saved.warnings
    )
    assert ("COMMON_SERVICES_EXCLUDED" in saved.warnings) is mixed
    assert [item.distinct for item in saved.items if item.timing] == [5]
    assert sum(item.kinds == ["IP"] for item in saved.items) == 1 + int(mixed)
    assert sum(item.kinds == ["CERT_SHA256", "DOMAIN"] for item in saved.items) == int(mixed)
    # The full profile can cover three residual labels on the timing winner.
    # Moving it to a reference to free a slot for the IP saves at most two.
    assert saved.observation_count == 80 + 2 * int(mixed)
    _assert_row_floor(saved)


def test_joint_window_full_profile_can_leave_the_shorter_demand_to_a_reference() -> None:
    rows = _window_cohort()
    rows.extend(
        dict(_window_packet(_WINDOW_PEERS[8], 0, 360, i), destination_port=8443, packet_count=2)
        for i in range(8)
    )
    scope = _window_scope(rows)
    for start, outside in ((_WINDOW_END, 56), (_WINDOW_END - timedelta(minutes=1), 0)):
        saved = _window_review(scope, start, _WINDOW_END, *_WINDOW_KEYS[:8])
        assert (saved.observation_count, saved.snapshot.outside_count) == (72, outside)
        assert sorted(row.distinct for row in saved.items) == [1] * 8 + [8]
        assert sum(row.timing for row in saved.items) == 1
        _assert_row_floor(saved)
    missing = _produced(scope, None)
    assert missing.snapshot.state == "MISSING" and missing.snapshot.outside_count == 0
    assert len(missing.items) == 1 and missing.page(1).items[0].timing


def _mixed_service_witness() -> bytes:
    from c2hunter_analysis.behavior_discovery import BehaviorScope, prepare_behavior_scope
    from c2hunter_analysis.domain import AnalysisContext, Flow

    from c2hunter_controller._discovery_scope import _behavior, _observation

    at = datetime(2025, 1, 1, tzinfo=UTC)
    host = "192.0.2.5"
    flows = []
    for index in range(32):
        peer = f"198.51.100.{index + 1}"
        aggregate = index >= 24
        flat = index < 8 or index == 24
        for j, offset in enumerate((0, 1, 3, 6, 10, 15, 21, 28)):
            flows.append(
                Flow(
                    "offline",
                    at + timedelta(seconds=4 * j if flat else offset),
                    host,
                    peer,
                    51000,
                    8443 if aggregate else 443,
                    "UDP",
                    "OUTBOUND",
                    packet_count=2 if aggregate else 1,
                    total_bytes=200 if flat else 100 * (j + 1),
                )
            )
    flows.append(
        Flow(
            "offline",
            at + timedelta(seconds=33),
            "198.51.100.25",
            host,
            8443,
            51000,
            "UDP",
            "INBOUND",
            packet_count=40,
            total_bytes=48000,
        )
    )
    context = AnalysisContext(
        "mixed", at, at + timedelta(hours=1), flows, internal_cidrs=("192.0.2.0/24",)
    )
    scope = prepare_behavior_scope(context, multistream=True)
    assert isinstance(scope, BehaviorScope)
    ranked = scope.rank()
    review = ReviewScope(
        rules=(),
        behavior=_behavior(ranked, set(scope.grouped)),
        observations=tuple(
            _observation(peer, flow) for peer, group in scope.grouped.items() for flow in group
        ),
        warnings=(*ranked.warnings, "PRODUCER_COMPLETENESS_UNKNOWN"),
        excluded=0,
    )
    matches = match_snapshot(
        tuple(Observation(*row) for row in review.observations),
        data=None,
        approved_sha256=None,
        reviewed_at=context.end,
    )
    return _assemble("review-test", review, matches, None, context.end)


def _reject_detached_count(saved: ReviewDocument, count: int) -> None:
    original = saved.model_dump_json().encode()
    page = saved.page(1)
    changed = saved.model_copy(update={"observation_count": count})
    with pytest.raises(ValueError, match="^REVIEW_INVALID$"):
        decode(changed.model_dump_json().encode(), saved.job_id)
    assert decode(original, saved.job_id).page(1) == page


@pytest.mark.parametrize("count", range(71, 80))
def test_mixed_service_winners_need_room_for_an_aggregate_profile(count: int) -> None:
    data = _mixed_service_witness()
    saved = decode(data, "review-test")
    assert saved.model_dump_json().encode() == data
    assert (saved.observation_count, saved.total, saved.snapshot.state) == (257, 9, "MISSING")
    assert all(row.behavior_score is not None for row in saved.items)
    expected = {f"198.51.100.{i}" for i in range(1, 9)}
    assert {row.peer for row in saved.items if row.timing} == expected
    assert [row.peer for row in saved.items if not row.timing] == ["198.51.100.25"]
    assert {"AGGREGATED_FLOW_TIMING_UNAVAILABLE", "INSUFFICIENT_FEATURE_COHORT"} <= set(
        saved.warnings
    )
    assert {"INSUFFICIENT_DISTINCT_TIMESTAMPS", "INSUFFICIENT_SERVICE_COHORT"}.isdisjoint(
        saved.warnings
    )
    _reject_detached_count(saved, count)


_AGGREGATE_PROFILE = "AGGREGATED_FLOW_TIMING_UNAVAILABLE"
_DEFICIENT_PACKET = "INSUFFICIENT_DISTINCT_TIMESTAMPS"
_FEATURE_GAP = "INSUFFICIENT_FEATURE_COHORT"
_SMALL_SERVICE = "INSUFFICIENT_SERVICE_COHORT"


@pytest.mark.parametrize(
    ("timed", "winners", "other", "profiles"),
    [
        (0, 0, (_DEFICIENT_PACKET, _SMALL_SERVICE), 2),
        (0, 0, (_DEFICIENT_PACKET, _FEATURE_GAP, _SMALL_SERVICE), 9),
        (0, 0, (_FEATURE_GAP,), 8),
        (0, 8, ("CAPTURE_CLOCK_UNCERTAINTY", _FEATURE_GAP), 8),
        (0, 16, (_DEFICIENT_PACKET, _FEATURE_GAP), 16),
        (1, 9, (_SMALL_SERVICE,), 10),
        (8, 8, (_SMALL_SERVICE,), 9),
        (8, 15, (_SMALL_SERVICE,), 16),
        (8, 16, (_FEATURE_GAP,), 16),
        (9, 16, (_SMALL_SERVICE,), 17),
        (9, 17, (_FEATURE_GAP,), 17),
        (9, 17, (_SMALL_SERVICE,), 18),
        (1, 16, (_DEFICIENT_PACKET, _FEATURE_GAP), 17),
        (8, 16, (_DEFICIENT_PACKET, _SMALL_SERVICE), 17),
        (8, 17, (_DEFICIENT_PACKET, _FEATURE_GAP), 17),
        (9, 17, (_DEFICIENT_PACKET, _FEATURE_GAP), 18),
        (17, 25, (_DEFICIENT_PACKET, _FEATURE_GAP), 26),
        (18, 30, (_DEFICIENT_PACKET, _FEATURE_GAP), 30),
        (248, 256, (_FEATURE_GAP,), 256),
    ],
)
def test_mixed_service_selector_allows_both_qualifying_cohorts(
    timed: int, winners: int, other: tuple[str, ...], profiles: int
) -> None:
    from dataclasses import replace

    # Selector compositions, not a claim that raw scoring can realize each mix.
    peers = tuple(f"2001:db8::{n + 1:x}" for n in range(profiles))
    scope = ReviewScope(
        rules=(),
        behavior=tuple((peer, 60, i < timed) for i, peer in enumerate(peers[:winners])),
        observations=tuple(
            (peer, _AT + timedelta(seconds=i), None, None) for peer in peers for i in range(8)
        ),
        warnings=(
            _AGGREGATE_PROFILE,
            "CAPTURE_CLOCK_UNOBSERVED",
            "PRODUCER_COMPLETENESS_UNKNOWN",
            *other,
        ),
        excluded=0,
    )
    saved = _produced(scope, None)
    assert (saved.total, saved.observation_count) == (winners, 8 * profiles)
    assert sum(row.timing for row in saved.items) == timed
    assert set(saved.warnings) == set(scope.warnings)
    _reject_detached_count(saved, 8 * profiles - 1)
    _reject_missing_warning(saved, _SMALL_SERVICE if _SMALL_SERVICE in other else _FEATURE_GAP)
    # These previously unflagged splits also fit two qualifying services.
    if (timed, winners, profiles) in {(8, 15, 16), (9, 16, 17), (8, 16, 17)}:
        both = tuple(sorted((set(scope.warnings) - {_SMALL_SERVICE}) | {_FEATURE_GAP}))
        alternative = _produced(replace(scope, warnings=both), None)
        assert alternative == saved.model_copy(update={"warnings": list(both)})
        _reject_detached_count(alternative, 8 * profiles - 1)


type _ServiceRow = tuple[str, datetime, str | None, str | None]


def _service_references(peers: tuple[str, ...], ticks: int) -> list[_ServiceRow]:
    assert len(set(peers)) == 8
    return [
        (
            peer,
            _WINDOW_END - timedelta(microseconds=i),
            _WINDOW_KEYS[i][1] if i < ticks else None,
            None,
        )
        for peer in peers
        for i in range(8)
    ]


def _service_window_selection(
    winners: tuple[str, ...], timed: int, ticks: int, rows: list[_ServiceRow], *other: str
) -> ReviewDocument:
    # Synthetic selector inputs still carry the mandatory service warnings.
    scope = ReviewScope(
        rules=(),
        behavior=tuple((peer, 60, i < timed) for i, peer in enumerate(winners)),
        observations=tuple(rows),
        warnings=(_AGGREGATE_PROFILE, "PRODUCER_COMPLETENESS_UNKNOWN", *other),
        excluded=0,
    )
    start = _WINDOW_END - timedelta(microseconds=ticks - 1)
    saved = _window_review(scope, start, _WINDOW_END, *_WINDOW_KEYS)
    assert sum(row.timing for row in saved.items) == timed
    assert saved.snapshot.outside_count == 8 * (8 - ticks)
    assert set(saved.warnings) == set(scope.warnings)
    return saved


@pytest.mark.parametrize(
    ("timed", "winners", "ticks", "minimum"),
    [(1, 7, 1, 78), (1, 8, 1, 79), (7, 8, 2, 73), (7, 9, 2, 81), (1, 9, 7, 87)],
)
def test_mixed_service_window_aggregate_cannot_buy_a_measured_reference(
    timed: int, winners: int, ticks: int, minimum: int
) -> None:
    peers = _WINDOW_PEERS[:winners]
    rows = _service_references(_WINDOW_PEERS[:8], ticks)
    for peer in peers[timed:8]:
        rows.append((peer, _WINDOW_END, _WINDOW_KEYS[ticks][1], None))
    for peer in peers[8:]:
        rows.extend((peer, _WINDOW_END, _WINDOW_KEYS[i % (ticks + 1)][1], None) for i in range(8))
    rows.extend([("203.0.113.10", _WINDOW_END, _WINDOW_KEYS[0][1], None)] * 8)
    warnings = (_DEFICIENT_PACKET,) if winners > 8 else ()
    saved = _service_window_selection(peers, timed, ticks, rows, *warnings, _SMALL_SERVICE)
    assert saved.observation_count == minimum
    assert sum(row.distinct for row in saved.items) + saved.snapshot.outside_count < minimum
    _reject_detached_count(saved, minimum - 1)
    _reject_missing_warning(saved, _SMALL_SERVICE)


@pytest.mark.parametrize(("timed", "ticks"), [(6, 1), (6, 2), (7, 1), (4, 7)])
def test_mixed_service_window_a_second_cohort_can_free_measured_references(
    timed: int, ticks: int
) -> None:
    # An aggregate cohort can own all eight high-demand winners, leaving
    # short measured credits for IOC-only peers even at a higher profile count.
    packet = _WINDOW_PEERS[:8]
    aggregate = tuple(f"198.51.100.{i}" for i in range(1, 9))
    rows = _service_references(packet, ticks)
    rows.extend((peer, _WINDOW_END, key, None) for peer in aggregate for _, key in _WINDOW_KEYS[:8])
    winners = packet[:timed] + aggregate
    saved = _service_window_selection(winners, timed, ticks, rows, _FEATURE_GAP)
    assert saved.observation_count == 128 and saved.total == 16
    assert sum(row.behavior_score is None for row in saved.items) == 8 - timed
    _reject_detached_count(saved, 127)


def _reject_missing_warning(saved: ReviewDocument, warning: str) -> None:
    original = saved.model_dump_json().encode()
    warnings = saved.warnings.copy()
    warnings.remove(warning)
    changed = saved.model_copy(update={"warnings": warnings})
    with pytest.raises(ValueError, match="^REVIEW_INVALID$"):
        decode(changed.model_dump_json().encode(), saved.job_id)
    assert decode(original, saved.job_id) == saved


def _ranked_services(policy: str, aggregates: int) -> ReviewDocument:
    from tests.test_discovery_scope_input import _PEER, _cohort, _saved

    # The same peers can have two services. Only the packet stream wins.
    packet = _cohort()[:64]
    extra = [dict(row, destination_port=8443, packet_count=2) for row in packet[: 8 * aggregates]]
    source = _saved(packet + extra, c2_policy_version=policy, minimum_candidate_score=100)
    saved = _produced(review_scope(source), None)
    assert saved.observation_count == 64 + 8 * aggregates
    assert [(item.peer, item.timing) for item in saved.items] == [(_PEER, True)]
    assert (_AGGREGATE_PROFILE in saved.warnings) == bool(aggregates)
    assert (_SMALL_SERVICE in saved.warnings) == (0 < aggregates < 8)
    assert (_FEATURE_GAP in saved.warnings) == (aggregates == 8)
    return saved


@pytest.mark.parametrize("policy", ["legacy", "service-v1"])
@pytest.mark.parametrize("aggregates", range(1, 9))
def test_ranked_aggregate_requires_small_service_or_feature_warning(
    policy: str, aggregates: int
) -> None:
    packet_only = _ranked_services(policy, 0)
    mixed = _ranked_services(policy, aggregates)
    assert packet_only.items == mixed.items
    _reject_missing_warning(mixed, _SMALL_SERVICE if aggregates < 8 else _FEATURE_GAP)


@pytest.mark.parametrize("peers", [1, 8])
def test_aggregate_without_winners_still_requires_a_service_or_feature_warning(peers: int) -> None:
    from tests.test_discovery_scope_input import _saved, _series

    rows = [dict(row, packet_count=2) for peer in _WINDOW_PEERS[:peers] for row in _series(peer)]
    saved = _produced(review_scope(_saved(rows, minimum_candidate_score=100)), None)
    assert saved.observation_count == 8 * peers and not saved.items
    assert _AGGREGATE_PROFILE in saved.warnings
    _reject_missing_warning(saved, _SMALL_SERVICE if peers < 8 else _FEATURE_GAP)


@pytest.mark.parametrize("policy", ["legacy", "service-v1"])
def test_qualified_services_require_two_cohorts_even_without_an_aggregate_winner(
    policy: str,
) -> None:
    saved = _ranked_services(policy, 8)
    assert saved.observation_count == 128
    _reject_detached_count(saved, 127)


def test_qualified_services_with_winners_in_both_groups_still_need_two_cohorts() -> None:
    saved = decode(_mixed_service_witness(), "review-test")
    assert sum(row.timing for row in saved.items) == 8 < saved.total
    _reject_detached_count(saved, 127)


@pytest.mark.parametrize("packets", [1, 7, 8])
def test_qualified_services_distinguish_a_deficient_packet_without_winners(packets: int) -> None:
    from tests.test_discovery_scope_input import _START, _saved, _series

    rows = [dict(row, packet_count=2) for peer in _WINDOW_PEERS[:8] for row in _series(peer)]
    rows.extend(
        dict(row, destination_port=8443, timestamp=_START)
        for peer in _WINDOW_PEERS[:packets]
        for row in _series(peer)
    )
    saved = _produced(review_scope(_saved(rows, minimum_candidate_score=100)), None)
    assert saved.observation_count == 64 + 8 * packets and not saved.items
    assert {_FEATURE_GAP, _DEFICIENT_PACKET, _AGGREGATE_PROFILE} <= set(saved.warnings)
    if packets < 8:
        _reject_missing_warning(saved, _SMALL_SERVICE)
    else:
        assert _SMALL_SERVICE not in saved.warnings
        _reject_detached_count(saved, 127)


@pytest.mark.parametrize("deficient", [False, True])
def test_qualified_services_preserve_per_peer_label_cost_at_one_tick(deficient: bool) -> None:
    rows = _window_cohort()
    rows.append(_window_packet(_WINDOW_PEERS[0], 0, 300, 1))
    rows.extend(
        dict(
            _window_packet(f"198.51.100.{n}", 0, 360, i % 2), destination_port=8443, packet_count=2
        )
        for n in range(1, 9)
        for i in range(8)
    )
    if deficient:
        rows.extend(_window_packet(_WINDOW_PEERS[8], 0, 300, i % 2) for i in range(8))
    saved = _window_review(_window_scope(rows), _WINDOW_END, _WINDOW_END, *_WINDOW_KEYS[:2])
    assert _SMALL_SERVICE not in saved.warnings and _FEATURE_GAP in saved.warnings
    assert (_DEFICIENT_PACKET in saved.warnings) is deficient
    assert [row.distinct for row in saved.items if row.timing] == [2]
    assert saved.snapshot.outside_count == 56
    # Every full stream is already needed for another peer's second label.
    assert saved.observation_count == 129 + 8 * int(deficient)
    assert sum(row.distinct for row in saved.items) + 56 < saved.observation_count
    _reject_detached_count(saved, saved.observation_count - 1)


@pytest.mark.parametrize("policy", ["legacy", "service-v1"])
@pytest.mark.parametrize("peers", [8, 9])
def test_packet_baseline_without_a_winner_still_needs_measured_peers(
    policy: str, peers: int
) -> None:
    from tests.test_discovery_scope_input import _START, _saved, _series

    rows = [
        dict(row, timestamp=_START + timedelta(seconds=j if i else 0), total_bytes=100)
        for i, ip in enumerate(_WINDOW_PEERS[:peers])
        for j, row in enumerate(_series(ip))
    ]
    saved = _produced(review_scope(_saved(rows, c2_policy_version=policy)), None)
    assert not saved.items and saved.observation_count == 8 * peers
    assert _DEFICIENT_PACKET in saved.warnings and _SMALL_SERVICE not in saved.warnings
    assert (_FEATURE_GAP in saved.warnings) == (peers == 8)
    _reject_detached_count(saved, 8 * peers - 1)
    if peers == 8:
        _reject_missing_warning(saved, _FEATURE_GAP)


@pytest.mark.parametrize("literal", ["::ffff:192.0.2.5", "::ffff:c000:205", "::FFFF:C000:0205"])
def test_mapped_rule_uses_private_tail_but_publishes_one_identity(literal: str) -> None:
    rule, addition = "::ffff:192.0.2.5", "::ffff:203.0.113.7"
    reserved = ("192.0.2.1", "192.0.2.2")
    saved = _scored_review(((literal, 0),), (*reserved, addition))
    expected = [addition, rule] if addition < literal else [rule, addition]
    assert saved["arms"][0]["selected"] == [rule]
    for arm in saved["arms"][1:]:
        assert arm["selected"] == [*reserved, *expected]
    assert sum(row["peer"] == rule for row in saved["items"]) == 1


def _uniform_profiles(peers: int, flat: int, *, aggregate: bool = False) -> list[dict[str, Any]]:
    from tests.test_discovery_scope_input import _START, _series

    return [
        dict(
            row,
            timestamp=_START + timedelta(microseconds=0 if i < flat else j),
            protocol="TCP",
            source_port=41000,
            destination_port=8443 if aggregate else 443,
            packet_count=2 if aggregate else 1,
            duration_seconds=0,
            total_bytes=240,
            domain=None,
        )
        for i, peer in enumerate(_WINDOW_PEERS[:peers])
        for j, row in enumerate(_series(peer))
    ]


def _winnerless_scope(policy: str, rows: list[dict[str, Any]]) -> ReviewScope:
    from tests.test_discovery_scope_input import _saved

    source = _saved(rows, c2_policy_version=policy, minimum_candidate_score=100)
    scope = review_scope(source)
    assert not scope.behavior
    assert len(scope.observations) == len(rows)
    return scope


@pytest.mark.parametrize("policy", ["legacy", "service-v1"])
@pytest.mark.parametrize(
    ("domains", "minimum", "count"),
    [
        (domains, minimum, count)
        for domains, minimum in ((16, 128), (17, 129), (24, 136))
        for count in range(127, minimum)
    ],
)
def test_dual_profile_labels_need_distinct_peers_in_each_service(
    policy: str, domains: int, minimum: int, count: int
) -> None:
    from tests.test_discovery_scope_input import _START

    keys = tuple(("DOMAIN", f"entry{i}.example.test") for i in range(domains))
    packet = _uniform_profiles(8, 8)
    aggregate = _uniform_profiles(8, 8, aggregate=True)
    # The same peer belongs to both cohorts, but neither can use it twice.
    for row, (_, name) in zip(packet[:8] + aggregate[:8], keys[:16], strict=True):
        row["domain"] = name
    aggregate.extend(dict(aggregate[0], domain=name) for _, name in keys[16:])
    scope = _winnerless_scope(policy, packet + aggregate)
    saved = _window_review(scope, _START, _START, *keys)
    assert (saved.snapshot.state, saved.snapshot.outside_count) == ("READY", 0)
    assert saved.observation_count == minimum
    assert [(item.peer, item.kinds, item.distinct) for item in saved.items] == [
        (_WINDOW_PEERS[0], ["DOMAIN"], domains)
    ]
    assert {_AGGREGATE_PROFILE, _DEFICIENT_PACKET, _FEATURE_GAP} <= set(saved.warnings)
    assert _SMALL_SERVICE not in saved.warnings
    _reject_detached_count(saved, count)


def _reject_detached_outside(saved: ReviewDocument, outside: int) -> None:
    original = saved.model_dump_json().encode()
    snapshot = saved.snapshot.model_copy(update={"outside_count": outside})
    changed = saved.model_copy(update={"snapshot": snapshot})
    with pytest.raises(ValueError, match="^REVIEW_INVALID$"):
        decode(changed.model_dump_json().encode(), saved.job_id)
    assert decode(original, saved.job_id) == saved


@pytest.mark.parametrize("policy", ["legacy", "service-v1"])
@pytest.mark.parametrize("one_short", [False, True])
@pytest.mark.parametrize(
    ("peers", "flat", "ticks", "outside"),
    [(1, 0, 1, 7), (8, 0, 1, 56), (9, 1, 1, 56), (8, 0, 2, 48)],
)
def test_measured_support_needs_outside_rows_without_winners(
    policy: str, one_short: bool, peers: int, flat: int, ticks: int, outside: int
) -> None:
    from tests.test_discovery_scope_input import _START

    scope = _winnerless_scope(policy, _uniform_profiles(peers, flat))
    saved = _window_review(scope, _START, _START + timedelta(microseconds=ticks - 1))
    assert saved.snapshot.state == "READY" and not saved.items
    assert (saved.observation_count, saved.snapshot.outside_count) == (8 * peers, outside)
    assert (_SMALL_SERVICE in saved.warnings) == (peers == 1)
    assert (_DEFICIENT_PACKET in saved.warnings) == bool(flat)
    assert {_AGGREGATE_PROFILE, _FEATURE_GAP}.isdisjoint(saved.warnings)
    assert "CAPTURE_CLOCK_UNOBSERVED" in saved.warnings
    _reject_detached_outside(saved, outside - 1 if one_short else 0)


@pytest.mark.parametrize("policy", ["legacy", "service-v1"])
@pytest.mark.parametrize(
    ("flat", "aggregate", "outside"), [(8, False, 0), (1, False, 49), (8, True, 0)]
)
def test_measured_support_allows_an_incomplete_recurrence_baseline(
    policy: str, flat: int, aggregate: bool, outside: int
) -> None:
    from tests.test_discovery_scope_input import _START

    scope = _winnerless_scope(policy, _uniform_profiles(8, flat, aggregate=aggregate))
    saved = _window_review(scope, _START, _START)
    assert not saved.items and saved.snapshot.outside_count == outside
    assert _FEATURE_GAP in saved.warnings and _SMALL_SERVICE not in saved.warnings
    assert (_AGGREGATE_PROFILE in saved.warnings) is aggregate
    assert (_DEFICIENT_PACKET in saved.warnings) is not aggregate


@pytest.mark.parametrize("policy", ["legacy", "service-v1"])
def test_measured_support_allows_wide_and_unevaluated_windows(policy: str) -> None:
    from tests.test_discovery_scope_input import _START

    scope = _winnerless_scope(policy, _uniform_profiles(8, 0))
    for state, saved in (
        ("READY", _window_review(scope, _START, _START + timedelta(microseconds=7))),
        ("MISSING", _produced(scope, None)),
        ("FUTURE", _produced(scope, (), _START)),
        ("EXPIRED", _produced(scope, (), _AT.replace(day=3))),
    ):
        assert (saved.snapshot.state, saved.snapshot.outside_count) == (state, 0)
        assert not saved.items and saved.observation_count == 64


@pytest.mark.parametrize("policy", ["legacy", "service-v1"])
@pytest.mark.parametrize("flat", [0, 1])
def test_measured_support_limits_each_peers_label_credit_without_winners(
    policy: str, flat: int
) -> None:
    from tests.test_discovery_scope_input import _START

    rows = _uniform_profiles(8 + flat, flat)
    first, second = _WINDOW_KEYS[:2]
    if flat:
        rows[0]["domain"], rows[1]["domain"] = first[1], second[1]
    measured = rows[8 * flat]
    measured["domain"] = first[1]
    rows.append(dict(measured, domain=second[1]))
    saved = _window_review(_winnerless_scope(policy, rows), _START, _START, first, second)
    assert [item.distinct for item in saved.items] == [2] * (1 + flat)
    assert saved.snapshot.outside_count == 56 and _FEATURE_GAP not in saved.warnings
    assert saved.observation_count == 65 + 8 * flat
    _reject_detached_count(saved, saved.observation_count - 1)


@pytest.mark.parametrize("policy", ["legacy", "service-v1"])
def test_measured_support_charges_a_small_packet_stream_on_a_qualifying_peer(policy: str) -> None:
    from tests.test_discovery_scope_input import _PEER, _START, _cohort, _saved

    rows = _cohort()[:64]
    for row in rows:
        if row["destination_ip"] == _PEER and row["timestamp"] == _START:
            row["domain"] = _WINDOW_KEYS[0][1]
    extra = [
        dict(row, destination_ip=_PEER, destination_port=8443) for row in _uniform_profiles(1, 0)
    ]
    extra[0]["domain"] = _WINDOW_KEYS[1][1]
    extra.append(dict(extra[0], domain=_WINDOW_KEYS[2][1]))
    source = _saved(rows + extra, c2_policy_version=policy, minimum_candidate_score=100)
    scope = review_scope(source)
    saved = _window_review(scope, _START, _START, *_WINDOW_KEYS[:3])
    assert _SMALL_SERVICE in saved.warnings
    assert {_AGGREGATE_PROFILE, _DEFICIENT_PACKET, _FEATURE_GAP}.isdisjoint(saved.warnings)
    assert [(item.peer, item.distinct, item.timing) for item in saved.items] == [(_PEER, 3, True)]
    assert (saved.observation_count, saved.snapshot.outside_count) == (73, 63)
    _reject_detached_outside(saved, 62)
    _reject_detached_count(saved, 72)


def _joint_service_source(policy: str, many: bool) -> ReviewScope:
    from tests import test_discovery_scope_input as f

    rows = f._cohort()[:64]
    assert len(rows) == 64 and len({row["destination_ip"] for row in rows}) == 8

    def group(peer: str, port: int, special: bool = False) -> None:
        for j in range(8):
            rows.append(
                f._row(
                    peer,
                    source_port=54002,
                    destination_port=port,
                    packet_count=2,
                    total_bytes=240 if special or not many else 240 * (j + 1),
                    timestamp=f._START,
                )
            )
        if special and many:
            rows.append(
                f._row(
                    f._HOST,
                    source_ip=peer,
                    source_port=port,
                    destination_port=54002,
                    direction="INBOUND",
                    packet_count=10,
                    total_bytes=60000,
                    timestamp=f._START,
                )
            )

    group("203.0.113.180", 9443)
    for service in range(8 if many else 1):
        for j in range(8):
            group(f"203.0.113.{90 + 8 * service + j}", 8500 + service, j == 0)
    source = f._saved(rows, minimum_candidate_score=100, c2_policy_version=policy)
    assert source.metadata[0]["status"] == "COMPLETED"
    scope = review_scope(source)
    assert len(scope.behavior) == (9 if many else 1)
    assert sum(item[2] for item in scope.behavior) == 1 and not scope.excluded
    return scope


def _reject_joint_pair(saved: ReviewDocument, count: int, outside: int) -> None:
    original = saved.model_dump_json().encode()
    snapshot = saved.snapshot.model_copy(update={"outside_count": outside})
    changed = saved.model_copy(update={"observation_count": count, "snapshot": snapshot})
    refused = False
    try:
        decode(changed.model_dump_json().encode(), saved.job_id)
    except ValueError as exc:
        assert exc.args == ("REVIEW_INVALID",)
        refused = True
    assert decode(original, saved.job_id) == saved
    assert refused, "accepted a detached pair with no joint support"


@pytest.mark.parametrize("policy", ["legacy", "service-v1"])
@pytest.mark.parametrize("many", [False, True])
@pytest.mark.parametrize(
    ("count", "outside"),
    [(n, o) for n in (80, 127, 135) for o in (56, 62)] + [(79, 56), (136, 55)],
)
def test_joint_support_needs_one_feasible_population(
    policy: str, many: bool, count: int, outside: int
) -> None:
    from dataclasses import replace

    from tests.test_discovery_scope_input import _START

    scope = _joint_service_source(policy, many)
    saved = _window_review(scope, _START, _START)
    assert (saved.snapshot.state, saved.snapshot.outside_count) == ("READY", 56)
    expected = (592, 9) if many else (136, 1)
    assert (saved.observation_count, saved.total) == expected
    assert {_AGGREGATE_PROFILE, _SMALL_SERVICE, _FEATURE_GAP} <= set(saved.warnings)
    assert _DEFICIENT_PACKET not in saved.warnings
    if not many:
        # Selector composition only: the genuine uniform group above did not win.
        extra = tuple((f"203.0.113.{i}", 32, False) for i in range(90, 98))
        selected = replace(scope, behavior=scope.behavior + extra)
        saved = _window_review(selected, _START, _START)
        assert (saved.observation_count, saved.snapshot.outside_count) == (136, 56)
    assert saved.total == saved.arms[-1].pool == 9
    assert all(row.behavior_score is not None for row in saved.items)
    assert sum(row.timing for row in saved.items) == 1
    _reject_joint_pair(saved, count, outside)


def _joint_selector_scope(
    winners: tuple[str, ...], timed: int, rows: list[_ServiceRow]
) -> ReviewScope:
    # Test the selector's support constraints, not the reachability of scores.
    return ReviewScope(
        rules=(),
        behavior=tuple((peer, 60, i < timed) for i, peer in enumerate(winners)),
        observations=tuple(rows),
        warnings=(
            _AGGREGATE_PROFILE,
            _SMALL_SERVICE,
            _FEATURE_GAP,
            "PRODUCER_COMPLETENESS_UNKNOWN",
        ),
        excluded=0,
    )


@pytest.mark.parametrize(("ticks", "outside"), [(1, 63), (2, 54)])
def test_joint_support_allows_only_packet_winners_with_a_small_aggregate(
    ticks: int, outside: int
) -> None:
    peers = _WINDOW_PEERS[:9]
    rows: list[_ServiceRow] = [
        (peer, _WINDOW_END - timedelta(microseconds=i), None, None)
        for peer in peers
        for i in range(8)
    ]
    rows.extend([(peers[0], _WINDOW_END, None, None)] * 8)
    scope = _joint_selector_scope(peers, 1, rows)
    start = _WINDOW_END - timedelta(microseconds=ticks - 1)
    saved = _window_review(scope, start, _WINDOW_END)
    assert (saved.total, saved.observation_count, saved.snapshot.outside_count) == (9, 80, outside)
    _reject_joint_pair(saved, 135, outside - 1)
    _reject_joint_pair(saved, 79, outside)
    missing = _produced(scope, None)
    assert (missing.snapshot.state, missing.snapshot.outside_count) == ("MISSING", 0)
    _reject_joint_pair(missing, 79, 0)


@pytest.mark.parametrize(("dual", "minimum", "outside"), [(False, 89, 63), (True, 137, 56)])
def test_joint_support_limits_repeated_credit_on_one_timed_peer(
    dual: bool, minimum: int, outside: int
) -> None:
    peers = _WINDOW_PEERS[:9]
    keys = tuple(("DOMAIN", f"joint{i}.example.test") for i in range(18))
    rows: list[_ServiceRow] = [
        (peer, _WINDOW_END - timedelta(microseconds=i), None, None)
        for peer in (peers[:8] if dual else peers)
        for i in range(8)
    ]
    # One measured tick, a small service, and (only for dual) one place in
    # the qualifying aggregate cohort. The remaining labels cost extra rows.
    rows[0] = (peers[0], _WINDOW_END, keys[0][1], None)
    rows.extend((peers[0], _WINDOW_END, key, None) for _, key in keys[1:])
    if dual:
        rows.extend((peer, _WINDOW_END, None, None) for peer in peers[2:] for _ in range(8))
    scope = _joint_selector_scope(peers, 1, rows)
    saved = _window_review(scope, _WINDOW_END, _WINDOW_END, *keys)
    assert (saved.observation_count, saved.snapshot.outside_count) == (minimum, outside)
    assert [(row.distinct, row.timing) for row in saved.items if row.kinds] == [(18, True)]
    _reject_joint_pair(saved, minimum - 1, outside)
    _reject_joint_pair(saved, 89, 62)


def test_joint_support_can_prefer_the_dual_label_budget_when_both_fit_time() -> None:
    packet = _WINDOW_PEERS[:8]
    aggregate = tuple(f"198.51.100.{i}" for i in range(1, 9))
    rows: list[_ServiceRow] = [
        (peer, _WINDOW_END - timedelta(microseconds=i), None, None)
        for peer in packet
        for i in range(1, 9)
    ]
    rows.extend((peer, _WINDOW_END, key, None) for peer in aggregate for _, key in _WINDOW_KEYS[:8])
    rows.extend([rows[0]] * 48)
    scope = _joint_selector_scope(packet + aggregate, 8, rows)
    saved = _window_review(scope, _WINDOW_END, _WINDOW_END, *_WINDOW_KEYS[:8])
    assert (saved.total, saved.observation_count, saved.snapshot.outside_count) == (16, 176, 112)
    assert sum(row.distinct for row in saved.items) == 64
    _reject_joint_pair(saved, 175, 112)


def test_joint_support_charges_winners_beyond_both_mandatory_sets() -> None:
    peers = tuple(f"2001:db8::{i + 1:x}" for i in range(18))
    rows: list[_ServiceRow] = [
        (peer, _WINDOW_END - timedelta(microseconds=i), None, None)
        for peer in peers[:9]
        for i in range(8)
    ]
    rows.extend((peer, _WINDOW_END, None, None) for peer in peers[9:] for _ in range(8))
    rows.extend([(peers[-1], _WINDOW_END, None, None)] * 8)
    saved = _window_review(_joint_selector_scope(peers, 9, rows), _WINDOW_END, _WINDOW_END)
    assert (saved.total, saved.observation_count, saved.snapshot.outside_count) == (18, 152, 63)
    assert sum(row.timing for row in saved.items) == 9
    _reject_joint_pair(saved, 151, 63)
    _reject_joint_pair(saved, 152, 62)
