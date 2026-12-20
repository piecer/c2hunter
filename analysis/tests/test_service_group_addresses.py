"""Observe live detector groups before evidence reduction hides duplicate keys."""

from dataclasses import replace
from datetime import timedelta

import pytest
from test_c2_address_budget import ROWS, START, _context, _record

from c2hunter_analysis import command_episodes, detectors, tcp_sessions
from c2hunter_analysis.c2_policy import service_scores
from c2hunter_analysis.domain import Flow, _sources
from c2hunter_analysis.service_scoring import capture_service_evidence


def _incoming():
    row = Flow(**_record(0))
    return replace(
        row,
        direction="INBOUND",
        protocol="UDP",
        source_ip=row.destination_ip,
        destination_ip=row.source_ip,
        source_port=443,
        destination_port=50000,
        payload_hash="a" * 64,
    )


def test_service_index_reuses_its_own_peer_before_capture_is_bound():
    first = _incoming()
    rows = [replace(first) for _ in range(ROWS)]
    ctx = _context(rows)
    with capture_service_evidence(ctx):
        outer = _sources.get()
        assert outer is not None and len(outer.service_keys) == ROWS
        peers = [outer.service_keys[id(row)][0] for row in rows]
        assert len(set(map(id, peers))) == 1
        assert peers[0] is outer.addresses.admit(first.source_ip)
        with capture_service_evidence(ctx):
            inner = _sources.get()
            assert inner is not None and inner is not outer
            peer = inner.addresses.admit(first.source_ip)
            assert peer == peers[0] and peer is not peers[0]
            assert all(inner.service_keys[id(row)][0] is peer for row in rows)
        assert _sources.get() is outer
    assert _sources.get() is None and all(row == first for row in rows)


def _invoke(ctx, detector, lane):
    if lane == "direct":
        return detector.analyze(ctx)
    if lane == "registry":
        return detectors.run_detectors(ctx)
    gate, _, warnings = service_scores(ctx, lambda: detectors.run_detectors(ctx), [], START, 5)
    assert warnings == {"COMMAND_LEGACY_FALLBACK", "SERVICE_SCOPE_FALLBACK"}
    return gate


@pytest.mark.parametrize("lane", ["direct", "registry", "captured"])
@pytest.mark.parametrize("group", ["inbound", "signature"])
def test_live_groups_reuse_changed_hosts_preserving_occurrences(monkeypatch, lane, group):
    first = _incoming()
    alternate = replace(first, destination_ip=first.destination_ip.replace("FD00", "fd00"))
    rows = [first, alternate, first] + [replace(first) for _ in range(ROWS - 2)]
    ctx = _context(rows)
    ctx.parameters["payload_signatures"] = [
        {"id": "synthetic", "enabled": True, "payload_hash": first.payload_hash}
    ]
    observed = []

    def record(values):
        assert len(values) == len(rows)
        assert all(value[1] is row for value, row in zip(values, rows, strict=True))
        assert {value[0] for value in values} == {first.destination_ip.lower()}
        observed.append(len({id(value[0]) for value in values}))
        index = _sources.get()
        if index is not None:
            assert values[0][0] is index.addresses.admit(first.destination_ip)

    command = detectors.CommandAttackDetector
    if group == "inbound":
        original = command._legacy_commands

        def commands(*args):
            groups = original(*args)
            assert list(groups) == [first.source_ip.lower()]
            record(next(iter(groups.values())))
            return groups

        monkeypatch.setattr(command, "_legacy_commands", staticmethod(commands))
        detector = command()
    else:
        support = detectors._signature_support

        def signature(context, values):
            record(values)
            return support(context, values)

        monkeypatch.setattr(detectors, "_signature_support", signature)
        detector = detectors.AnalystPayloadSignatureDetector()
    gate = _invoke(ctx, detector, lane)
    if group == "signature":
        (item,) = [e for e in gate if e.type == "ANALYST_PAYLOAD_SIGNATURE"]
        assert item.candidate_ip == first.source_ip.lower()
        assert item.hosts == (first.destination_ip.lower(),)
        assert item.metrics["matched_flow_count"] == len(rows)
    assert observed == [1]
    assert _sources.get() is None and ctx.flows is rows and first == _incoming()


def test_standalone_signature_enforces_changed_address_budget():
    rows = [Flow(**_record(i), payload_hash="match") for i in range(ROWS + 1)]
    ctx = _context(rows)
    ctx.parameters["payload_signatures"] = [{"id": "s", "enabled": True, "payload_hash": "match"}]
    detector = detectors.AnalystPayloadSignatureDetector()
    with pytest.raises(ValueError, match="service-v1.*16384"):
        detector.analyze(ctx)
    assert len(detector.analyze(replace(ctx, flows=rows[:-1]))) == ROWS


def test_standalone_registry_shares_changed_keys_only_for_the_builtin_pass():
    first = _incoming()
    rows = [replace(first, timestamp=START + timedelta(seconds=i * 30)) for i in range(5)]
    ctx = _context(rows)
    ctx.parameters["payload_signatures"] = [
        {"id": "s", "enabled": True, "payload_hash": first.payload_hash}
    ]

    def observe():
        gate = detectors.run_detectors(ctx)
        assert {"PERIODIC_BEACON", "ANALYST_PAYLOAD_SIGNATURE"} <= {e.type for e in gate}
        assert len({id(e.hosts[0]) for e in gate}) == 1
        assert len({id(e.candidate_ip) for e in gate}) == 1
        return gate[0].hosts[0]

    assert observe() is not observe()


def test_admitted_command_anchors_reuse_host_and_stream_peer(monkeypatch):
    first = _incoming()
    rows = [
        replace(first, timestamp=START + timedelta(seconds=i), source_port=443 + i % 2)
        for i in range(64)
    ]
    analyze = command_episodes._analyze
    seen = []

    def observe(index, *args):
        keys = [key[0] for key in index.streams]
        commands = [group for stream in index.streams.values() for group in stream.values()]
        assert len(keys) == 2 and len(commands) == len(rows)
        assert {id(row) for group in commands for row in group.values()} == set(map(id, rows))
        seen.append((len(set(map(id, keys))), len({id(h) for group in commands for h in group})))
        return analyze(index, *args)

    monkeypatch.setattr(command_episodes, "_analyze", observe)
    assert detectors.CommandAttackDetector().analyze(_context(rows)) == []
    assert seen == [(1, 1)]


def test_standalone_observed_retry_keys_reuse_both_changed_endpoints(monkeypatch):
    rows = [
        replace(
            Flow(**_record(0)),
            source_port=10000 + i,
            tcp_syn_only_count=1,
            tcp_syn_only_observations=((0, i),),
        )
        for i in range(64)
    ]
    original = tcp_sessions._observed_retry_keys
    seen = []

    def observe(ctx, records):
        keys = original(ctx, records)
        assert len(keys) == len(rows)
        seen.append((len({id(k[1]) for k in keys}), len({id(k[2]) for k in keys})))
        return keys

    monkeypatch.setattr(tcp_sessions, "_observed_retry_keys", observe)
    tcp_sessions.bounded_syn_retry_selections(_context(rows))
    assert seen == [(1, 1)]
