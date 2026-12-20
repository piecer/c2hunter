"""Count internal IPs, not custom spellings, without rewriting detector evidence."""

from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
from ipaddress import ip_address

import pytest
from test_c2_policy_scope import START, Plugin, context

from c2hunter_analysis import domain
from c2hunter_analysis._detector_common import _base_evidence, _sources
from c2hunter_analysis.c2_input import normalize_flows
from c2hunter_analysis.c2_policy import service_scores
from c2hunter_analysis.candidate_selection import select_scored_candidates
from c2hunter_analysis.custom import CustomDetector
from c2hunter_analysis.detectors import DEFAULT_DETECTORS, run_detectors
from c2hunter_analysis.domain import AllowlistEntry, Evidence
from c2hunter_analysis.service_scoring import capture_service_evidence, score_service_candidates

PEER = "2001:db8::8"
RAW_PEER = ip_address(PEER).exploded
HOST = "fd00::1"
RAW_HOST = ip_address(HOST).exploded.upper()
RULES = [AllowlistEntry("IP", "192.0.2.9", "unrelated")] * 129
ITEM = Evidence(
    RAW_PEER,
    "NON_WELL_KNOWN_PORT",
    "plugin",
    "1",
    25,
    25,
    "observed high ports",
    hosts=(RAW_HOST,),
    sensors=("s",),
    metrics={"sample_count": 5},
)


def high_ports(two_clients, normalized):
    rows = [
        dict(
            sensor_id="s",
            timestamp=START + timedelta(seconds=t),
            source_ip="fd00::2" if two_clients and i == 4 else RAW_HOST,
            destination_ip=RAW_PEER,
            source_port=41000 + i,
            destination_port=8443 + i % 2,
            protocol="TCP",
            direction="OUTBOUND",
            total_bytes=240,
            packet_count=3,
            payload_length=40,
        )
        for i, t in enumerate((0, 10, 22, 39, 44))
    ]
    flows = normalize_flows(rows, require_timestamp=True, service_v1=normalized)
    assert rows[0]["source_ip"] == RAW_HOST and rows[0]["destination_ip"] == RAW_PEER
    return replace(context(flows), internal_cidrs=("fd00::/8",))


@pytest.mark.parametrize("normalized", [False, True])
@pytest.mark.parametrize("pressure", [False, True])
@pytest.mark.parametrize("two_clients", [False, True])
@pytest.mark.parametrize("validated", [False, True])
def test_mixed_service_builtin_and_custom_use_one_client_key(
    normalized, pressure, two_clients, validated
):
    ctx = high_ports(two_clients, normalized)
    original = deepcopy(ctx)
    item = replace(ITEM, hosts=(RAW_HOST, "FD00:0::02")) if two_clients else ITEM
    source = deepcopy(item)
    plugin = Plugin(item)
    detector = CustomDetector.from_object(plugin) if validated else plugin
    gate, (candidate,), warnings = service_scores(
        ctx,
        lambda: run_detectors(ctx, (*DEFAULT_DETECTORS, detector)),
        RULES if pressure else [],
        START,
        5,
    )
    assert plugin.calls == 1 and plugin.items[0] is item and item == source
    assert ctx == original and _sources.get() is None
    assert {e.candidate_ip for e in gate} == {candidate.candidate_ip} == {PEER}
    assert ("SERVICE_SCOPE_FALLBACK" in warnings) == pressure
    assert ("SERVICE_POLICY_APPLIED" in warnings) != pressure
    assert [e.detector for e in candidate.evidence] == ["non_well_known_port", "plugin"]
    assert candidate.evidence[-1].hosts is item.hosts
    assert candidate.score == (25 if two_clients else 5)
    assert candidate.hosts == ((HOST, "fd00::2") if two_clients else (HOST,))
    assert [(a.kind, a.points) for a in candidate.adjustments] == (
        [] if two_clients else [("SINGLE_HOST", -20)]
    )
    assert bool(select_scored_candidates([candidate], 10, 100)[0]) == two_clients


def score(ctx, items, rules):
    warnings = set()
    (candidate,) = score_service_candidates(
        ctx, items, allowlist=rules, now=START, minimum_samples=5, warnings=warnings
    )
    assert ("SERVICE_SCOPE_FALLBACK" in warnings) == bool(rules)
    return candidate


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("rules", [[], RULES], ids=["scoped", "fallback"])
def test_direct_callback_and_sequences_preserve_gate_order_and_originals(reverse, rules):
    ctx = context([])
    canonical = replace(ITEM, candidate_ip=PEER, hosts=(HOST,), detector="other")
    supplied = [ITEM, canonical, ITEM]
    if reverse:
        supplied = [canonical, ITEM, ITEM]
    before = deepcopy(supplied)
    original = tuple(supplied)
    calls = []

    def detect():
        calls.append(True)
        return supplied

    gate, (candidate,), warnings = service_scores(ctx, detect, rules, START, 5)
    assert calls == [True] and ("SERVICE_SCOPE_FALLBACK" in warnings) == bool(rules)
    assert tuple(gate) == candidate.evidence
    assert tuple(gate) == tuple(replace(e, candidate_ip=PEER) for e in supplied)
    assert gate[0 if reverse else 1] is canonical
    assert gate[-1] is gate[1 if reverse else 0] and gate[-1].hosts is ITEM.hosts
    assert candidate.hosts == (HOST,) and candidate.score == 5
    for container in (supplied, supplied.copy(), original):
        assert score(ctx, container, rules) == candidate
        assert all(a is b for a, b in zip(container, original, strict=True))
    assert supplied == before and ctx.parameters == {"c2_policy_version": "service-v1"}


@pytest.mark.parametrize("validated", [False, True])
@pytest.mark.parametrize("original_first", [False, True])
def test_late_fallback_keeps_copied_witnesses_and_direct_tail(validated, original_first):
    ctx = high_ports(False, True)
    plugin = Plugin(ITEM)
    detector = CustomDetector.from_object(plugin) if validated else plugin
    tail = replace(ITEM, candidate_ip=PEER, hosts=("FD00:0::01", HOST), detector="tail")
    with capture_service_evidence(ctx):
        gate = run_detectors(ctx, (*DEFAULT_DETECTORS, detector))
        gate.append(tail)
        copied, frozen = gate.copy(), tuple(gate)
        containers = (gate, copied, frozen) if original_first else (frozen, copied, gate)
        for items in containers:
            candidate = score(ctx, items, RULES)
            assert candidate.score == 5 and candidate.hosts == (HOST,)
            assert [e.detector for e in candidate.evidence] == [
                "non_well_known_port",
                "plugin",
                "tail",
            ]
            assert candidate.evidence[-1] is tail and gate[-1] is tail
            assert all(a is b for a, b in zip(copied, frozen, strict=True))
    assert plugin.calls == 1 and plugin.items == (ITEM,)
    assert _sources.get() is None


@pytest.mark.parametrize("version", [None, "legacy", "service-v1"])
@pytest.mark.parametrize("validated", [False, True])
def test_only_service_address_keys_collapse_and_operational_labels_do_not_score(version, validated):
    ctx = replace(context([]), parameters={} if version is None else {"c2_policy_version": version})
    hosts = (RAW_HOST, HOST, "fd00::0001")
    labels = ("Printer:A", "printer:A", "fe80::1%lan", "fd00::1 ", "x:" * 40, "10.0.0.1")
    primary = replace(ITEM, candidate_ip="192.0.2.1", hosts=hosts)
    status = replace(primary, type="TCP_COMMUNICATION_ATTEMPT_PATTERN", hosts=labels)
    plugin = Plugin(primary, status)
    detector = CustomDetector.from_object(plugin) if validated else plugin
    gate, (candidate,), _ = service_scores(
        ctx, lambda: run_detectors(ctx, (detector,)), [], START, 5
    )
    assert gate[0].hosts is hosts and gate[1].hosts is labels
    expected = (HOST,) if version == "service-v1" else hosts
    assert candidate.hosts == tuple(sorted((*expected, *labels)))
    assert candidate.score == (5 if version == "service-v1" else 25)
    assert plugin.calls == 1


@pytest.mark.parametrize("rules", [[], RULES], ids=["scoped", "fallback"])
def test_changed_hosts_and_peers_share_budget_without_retaining_duplicate_spellings(rules):
    ctx = context([])
    # One changed peer and 16,383 changed host keys. Existing aliases, canonical
    # inputs, and literal labels are still admissible when the pool is full.
    hosts = tuple(f"FD01::{i:X}" for i in range(1, 16_384))
    item = replace(ITEM, hosts=hosts)
    repeated = replace(ITEM, hosts=("fd01:0::1", "fd02::1", "rack:1"))
    extra = replace(ITEM, hosts=("FD02::1",))
    with capture_service_evidence(ctx):
        full = score(ctx, (item, repeated), rules)
        assert len(full.hosts) == 16_385
        assert full.evidence[0].hosts is hosts
        assert score(ctx, [repeated], rules).hosts == ("fd01::1", "fd02::1", "rack:1")
        with pytest.raises(ValueError, match="service-v1.*16384"):
            score(ctx, [extra], rules)
    assert score(ctx, [extra], rules).hosts == ("fd02::1",)
    assert item.hosts is hosts and _sources.get() is None


@pytest.mark.parametrize("validated", [False, True])
@pytest.mark.parametrize("rules", [[], RULES], ids=["scoped", "fallback"])
def test_alias_identity_reused_across_peers_without_per_occurrence_host_copies(validated, rules):
    ctx = context([])
    hosts = (RAW_HOST, "FD00:0::01") * 1024
    first = replace(ITEM, candidate_ip="192.0.2.2", hosts=hosts)
    second = replace(ITEM, candidate_ip="192.0.2.1", hosts=("FD00::01",))
    plugin = Plugin(first, second, first)
    detector = CustomDetector.from_object(plugin) if validated else plugin
    gate, (a, b), _ = service_scores(ctx, lambda: run_detectors(ctx, (detector,)), rules, START, 5)
    assert (a.candidate_ip, b.candidate_ip) == ("192.0.2.1", "192.0.2.2")
    assert a.score == b.score == 5 and a.hosts == b.hosts == (HOST,)
    assert a.hosts[0] is b.hosts[0]
    assert gate[0].hosts is gate[2].hosts is hosts
    assert all(e.hosts is hosts for e in b.evidence)
    assert plugin.calls == 1


@pytest.mark.parametrize("wide", [False, True])
def test_repeated_aliases_do_not_reparse_every_host_occurrence(monkeypatch, wide):
    original = domain.ip_address
    parses = 0

    def track(value):
        nonlocal parses
        parses += 1
        return original(value)

    monkeypatch.setattr(domain, "ip_address", track)
    aliases = tuple(f"FD01::{i:X}" for i in range(1, 257)) if wide else (RAW_HOST, "FD00::01")
    hosts = aliases if wide else aliases * 8192
    item = replace(ITEM, candidate_ip="192.0.2.1", hosts=hosts)
    items = [replace(item) for _ in range(64)] if wide else [item]
    candidate = score(context([]), items, [])
    expected = tuple(sorted(h.lower() for h in aliases)) if wide else (HOST,)
    assert candidate.hosts == expected and candidate.score == (25 if wide else 5)
    assert all(e.hosts is hosts for e in candidate.evidence)
    assert len(candidate.evidence) == len(items)
    assert 0 < parses <= 4 * len(aliases)


def test_direct_row_witness_survives_host_comparison_but_not_an_equal_external_copy():
    ctx = high_ports(False, False)
    rows = [row for row in ctx.flows if row.destination_port == 8443]
    bulk = replace(rows[0], destination_port=80, total_bytes=60_000_000)
    ctx = replace(ctx, flows=[*ctx.flows, bulk])
    with capture_service_evidence(ctx):
        item = _base_evidence(
            RAW_PEER,
            ITEM.type,
            ITEM.detector,
            25,
            [(RAW_HOST if i else HOST, row) for i, row in enumerate(rows)],
            {"sample_count": 5},
            "ports",
        )
        (keyed,) = run_detectors(ctx, (Plugin(item),))
        assert keyed.candidate_ip == PEER and keyed.hosts is item.hosts
        assert item.candidate_ip == RAW_PEER and set(item.hosts) == {HOST, RAW_HOST}
        matched = score(ctx, (keyed,), [])
        detached = score(ctx, (replace(keyed),), [])
        assert matched.hosts == detached.hosts == (HOST,)
        assert matched.score == 5 and [a.kind for a in matched.adjustments] == ["SINGLE_HOST"]
        assert detached.score == 0
        assert [a.kind for a in detached.adjustments] == ["SINGLE_HOST", "HIGH_VOLUME"]


@pytest.mark.parametrize(
    "hosts, expected",
    [
        (("rack:1", "rack:1"), ("rack:1",)),
        (("Rack:1", "rack:1"), ("Rack:1", "rack:1")),
        (("fd00::1 ", RAW_HOST), (HOST, "fd00::1 ")),
        (
            ("10.0.0.1", "::ffff:10.0.0.1", "::FFFF:a00:1"),
            ("10.0.0.1", str(ip_address("::ffff:a00:1"))),
        ),
    ],
)
def test_opaque_labels_and_different_address_families_remain_distinct(hosts, expected):
    item = replace(ITEM, hosts=hosts)
    for rules in ([], RULES):
        candidate = score(context([]), (item,), rules)
        assert candidate.hosts == expected and candidate.evidence[0].hosts is hosts
        assert candidate.score == (5 if len(expected) == 1 else 25)
