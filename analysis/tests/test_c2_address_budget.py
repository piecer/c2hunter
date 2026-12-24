"""Numeric service endpoints are bounded by changed identities, not row count."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from c2hunter_analysis.c2_input import normalize_flows
from c2hunter_analysis.domain import AnalysisContext, Flow

START = datetime(2026, 7, 20, tzinfo=UTC)
ROWS = 8192


def _record(i):
    return {
        "sensor_id": "s1",
        "timestamp": START,
        "source_ip": f"FD00:1111:2222:3333:4444:5555:6666:{0xA000 + i:X}",
        "destination_ip": f"2001:DB81:2222:3333:4444:5555:6666:{0xA000 + i:X}",
        "source_port": 50000,
        "destination_port": 443,
        "protocol": "TCP",
        "direction": "OUTBOUND",
    }


def _normalize(records):
    return normalize_flows(records, require_timestamp=True, service_v1=True)


def test_repeated_canonical_endpoints_are_parsed_once_per_pool(monkeypatch):
    from c2hunter_analysis import domain

    calls = []
    parse = domain.ip_address

    def counted(value):
        calls.append(value)
        return parse(value)

    monkeypatch.setattr(domain, "ip_address", counted)
    host, peer = "10.0.0.1", "2001:db8::1"
    for _ in range(2):
        pool = domain.ServiceAddressPool()
        for _ in range(10):
            for original in (host, peer):
                spelling = original.encode().decode()
                assert pool.admit(spelling) is spelling
    assert calls == [host, peer, host, peer]
    with pytest.raises(ValueError, match="unscoped IP"):
        pool.admit(peer + "%other")


def test_full_pool_reuses_first_identity_across_sides_and_aliases_without_eviction():
    rows = [_record(i) for i in range(ROWS)]
    first = rows[0]
    swapped = dict(
        first,
        source_ip=first["destination_ip"].replace("DB81", "db81"),
        destination_ip=first["source_ip"].replace("FD00", "fd00"),
    )
    rows.extend([swapped, first])
    flows = _normalize(iter(rows))
    assert len(flows) == ROWS + 2
    assert flows[0] is not flows[-1]
    assert flows[0].source_ip == first["source_ip"].lower()
    assert flows[0].destination_ip == first["destination_ip"].lower()
    assert flows[0].source_ip is flows[-2].destination_ip is flows[-1].source_ip
    assert flows[0].destination_ip is flows[-2].source_ip is flows[-1].destination_ip
    assert first == _record(0)
    other = _normalize([first])[0]
    assert other == flows[0] and other.source_ip is not flows[0].source_ip


@pytest.mark.parametrize("side", ["source_ip", "destination_ip"])
def test_one_new_alias_over_capacity_refuses_whole_stream_at_that_endpoint(side):
    def records():
        for i in range(ROWS):
            yield _record(i)
        yield {**_record(0), side: _record(ROWS)[side]}
        pytest.fail("consumed a row after address budget exhaustion")

    with pytest.raises(ValueError, match="service-v1.*16384"):
        _normalize(records())


def test_canonical_rows_do_not_spend_the_pool_and_legacy_keeps_every_literal():
    aliases = [_record(i) for i in range(ROWS + 1)]
    canonical = [
        dict(row, source_ip=row["source_ip"].lower(), destination_ip=row["destination_ip"].lower())
        for row in aliases
    ]
    for rows, service in ((aliases, False), (canonical, True)):
        flows = normalize_flows(rows, require_timestamp=True, service_v1=service)
        for flow, row in zip(flows, rows, strict=True):
            assert flow.source_ip is row["source_ip"]
            assert flow.destination_ip is row["destination_ip"]
    mixed = _normalize([*aliases[:-1], *canonical])
    assert mixed[-1].source_ip is canonical[-1]["source_ip"]
    assert mixed[-1].destination_ip is canonical[-1]["destination_ip"]


@pytest.mark.parametrize("side", ["source_ip", "destination_ip"])
@pytest.mark.parametrize("invalid", [None, 7, b"abcd", "", "not-an-ip", "::1%eth0", "x" * 46])
def test_unsupported_stored_endpoints_are_not_guessed(side, invalid):
    row = _record(0)
    row[side] = invalid
    with pytest.raises(ValueError, match="^service-v1 requires unscoped IP endpoints$"):
        _normalize([_record(1), row])
    del row[side]
    with pytest.raises(ValueError, match="^service-v1 requires unscoped IP endpoints$"):
        _normalize([row])


def _context(rows):
    return AnalysisContext(
        "direct",
        START,
        START + timedelta(minutes=10),
        rows,
        internal_cidrs=("fd00::/8",),
        parameters={"c2_policy_version": "service-v1"},
    )


@pytest.mark.parametrize("direction", ["INBOUND", "UNKNOWN", "BIDIRECTIONAL"])
@pytest.mark.parametrize("peer,host", [("2001:0DB8::8", "fd00::1"), ("2001:db8::8", "FD00::01")])
def test_direct_numeric_profile_joins_the_two_sides_of_only_one_connection(direction, peer, host):
    outbound = Flow(
        "s1", START, "fd00::1", "2001:db8::8", 50000, 443, "TCP", "OUTBOUND", total_bytes=100
    )
    bulk = Flow(
        "s1",
        START + timedelta(seconds=15),
        peer,
        host,
        443,
        50000,
        "TCP",
        direction,
        packet_count=20,
        total_bytes=60_000_000,
    )
    records = [
        outbound,
        bulk,
        replace(outbound, source_port=50001),
        replace(outbound, destination_port=80),
        replace(outbound, sensor_id="s2"),
        replace(outbound, source_ip="fd00::2"),
        replace(outbound, timestamp=START + timedelta(seconds=76)),
        replace(outbound, protocol="UDP"),
        replace(outbound, direction="UNKNOWN", destination_ip="fd00::3"),
    ]
    for rows in (records, records[::-1]):
        context = _context(rows)
        assert context.candidate_traffic_profiles() == {
            "2001:db8::8": {
                "flow_count": 8,
                "total_bytes": 60_000_700,
                "total_packets": 27,
                "tcp_session_count": 6,
                "max_tcp_session_bytes": 60_000_100,
                "max_tcp_session_packets": 21,
            }
        }
        assert context.flows is rows and any(row is bulk for row in context.scoped_flows())
        assert (bulk.source_ip, bulk.destination_ip) == (peer, host)
        for parameters in ({}, {"c2_policy_version": "legacy"}):
            old = replace(context, parameters=parameters).candidate_traffic_profiles()
            assert set(old) == {peer, outbound.destination_ip}
            assert old[peer]["max_tcp_session_bytes"] == 60_000_000


def test_direct_profile_cannot_expand_beyond_the_changed_address_budget():
    rows = [Flow(**_record(i)) for i in range(ROWS)]
    rows.append(replace(rows[0], destination_ip=_record(ROWS)["destination_ip"]))
    with pytest.raises(ValueError, match="service-v1.*16384"):
        _context(rows).candidate_traffic_profiles()
