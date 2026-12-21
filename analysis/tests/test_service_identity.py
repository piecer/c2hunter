"""Versioned facts for a single offline, retrospective comparison."""

from dataclasses import FrozenInstanceError, replace
from importlib.util import find_spec

import pytest


def test_identity_is_immutable_and_distinguishes_service_not_peer() -> None:
    assert find_spec("c2hunter_analysis._service_types") is not None
    from c2hunter_analysis._service_types import VERSION, Event, Key, Lease, Period, Series

    assert VERSION == "service-history-v1"
    key = Key("site", "10.0.0.1", "one", "TCP", 443, "tenant.example.test")
    keys = {
        key,
        replace(key, sensor="branch"),
        replace(key, host="10.0.0.2"),
        replace(key, epoch="two"),
        replace(key, protocol="UDP"),
        replace(key, port=8443),
        replace(key, domain="cdn.example.test"),
    }
    assert len(keys) == 7
    lease = Lease(key.host, "192.0.2.1", key.domain, 10, 20)
    event = Event(12, lease.peer, 45000, True, 80, lease.at_us, lease.until_us)
    other = Event(22, "192.0.2.2", 45001, True, 80)
    period = Period(0, 100, None, (Series(key, (event, other)),))
    assert period.series[0].events[1].dns_at_us is None
    for item in (key, event, lease, period, period.series[0]):
        assert ".test" not in repr(item)
        with pytest.raises(FrozenInstanceError):
            setattr(item, next(iter(type(item).__slots__)), None)
