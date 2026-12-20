"""Direct detector inputs retain canonical endpoints, not one string per row."""

from dataclasses import replace

import pytest
from test_c2_address_budget import ROWS, START, _context, _record

from c2hunter_analysis import tcp_sessions as tcp
from c2hunter_analysis._detector_common import _sources
from c2hunter_analysis.c2_policy import service_scores
from c2hunter_analysis.detectors import CommonDestinationDetector, run_detectors
from c2hunter_analysis.domain import Flow
from c2hunter_analysis.service_scoring import capture_service_evidence


@pytest.mark.parametrize("count", [ROWS, ROWS + 1])
def test_direct_groups_and_distinct_connections_reuse_both_endpoints(count):
    base = Flow(**_record(0))
    rows = [replace(base, source_port=10000 + i) for i in range(count)]
    ctx = _context(rows)
    peer = base.destination_ip.lower()
    host = base.source_ip.lower()
    with capture_service_evidence(ctx):
        raw, profiles = tcp.tcp_profiles(ctx)
        assert len(profiles[peer]) == count
        assert len(raw[peer]) == count
        assert all(row is rows[i] and name == host for i, (name, row) in enumerate(raw[peer]))
        assert len({id(name) for name, _ in raw[peer]}) == 1
        (group_peer,) = raw
        assert all(key[1] is group_peer and key[2] is raw[peer][0][0] for key in profiles[peer])
        assert all(row.source_ip == base.source_ip for row in rows)
    assert _sources.get() is None
    separate, connections = tcp.tcp_profiles(ctx)
    assert separate[peer][0][0] is not raw[peer][0][0]
    assert len({id(name) for name, _ in separate[peer]}) == 1
    assert len({id(key[1]) for key in connections[peer]}) == 1
    assert len({id(key[2]) for key in connections[peer]}) == 1
    legacy, _ = tcp.tcp_profiles(replace(ctx, parameters={}))
    assert all(name is base.source_ip for name, _ in legacy[base.destination_ip])


def test_direct_detector_reuses_hosts_through_refusal(monkeypatch):
    rows = [replace(Flow(**_record(0)), protocol="UDP") for _ in range(16386)]
    ctx = _context(rows)
    original = tcp._raw_groups
    observations = []

    def measure(context):
        raw = original(context)
        (group,) = raw.values()
        observations.append((len(group), len({id(host) for host, _ in group})))
        return raw

    monkeypatch.setattr(tcp, "_raw_groups", measure)
    _, _, warnings = service_scores(
        ctx, lambda: run_detectors(ctx, (CommonDestinationDetector(),)), [], START, 5
    )
    assert "SERVICE_SCOPE_FALLBACK" in warnings
    assert observations and set(observations) == {(len(rows), 1)}


def test_direct_detector_stops_at_the_changed_address_limit_even_without_scoring():
    rows = [Flow(**_record(i)) for i in range(ROWS + 1)]
    ctx = _context(rows)
    with pytest.raises(ValueError, match="service-v1.*16384"):
        with capture_service_evidence(ctx):
            run_detectors(ctx, (CommonDestinationDetector(),))
    assert _sources.get() is None
