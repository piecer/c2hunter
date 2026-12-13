"""Exercise the suppress-audit predicate without a database."""

from copy import deepcopy

import pytest

from c2hunter_controller.heartbeat_audit import routine_telemetry
from tests.test_postgres_heartbeat_audit import CONTEXT, baseline, telemetry


@pytest.mark.parametrize(
    "field,value,routine",
    [
        ("last_heartbeat_at", "2026-01-01T00:00:30Z", True),
        ("last_heartbeat_at", "2026-01-01T00:00:30.000001Z", False),
        ("reported_at", "2026-01-01T00:00:31Z", True),
        ("reported_at", "2026-01-01T00:00:01", False),
        ("clock_offset_ms", -2000, True),
        ("clock_offset_ms", -2001, False),
        ("cpu_percent", 100, True),
        ("cpu_percent", True, False),
        ("dropped_packets", 1, False),
        ("pending_bytes", 0, True),
        ("pending_bytes", -1, False),
        ("received_packets", 9, False),
        ("unknown", True, False),
    ],
)
def test_telemetry_boundaries(field, value, routine):
    before, after = baseline(), telemetry()
    after[field] = value
    assert routine_telemetry(before, after, **CONTEXT) is routine


@pytest.mark.parametrize(
    "change,routine",
    [
        ("normal", True),
        ("duplicate", False),
        ("counter_reset", False),
        ("drop", False),
        ("unknown_type_change", False),
        ("bad_job", False),
        ("bad_completion", False),
    ],
)
def test_only_received_interface_packets_are_volatile(change, routine):
    before, after = baseline(), telemetry()
    for sensor in (before, after):
        sensor["active_job_ids"] = ["" if change == "bad_job" else "running"]
        sensor["completed_capture_jobs"] = [
            {"job_id": "finished", "stop_reason": None if change == "bad_completion" else "DONE"}
        ]
        sensor["interfaces"][0]["future"] = 1
        if change == "duplicate":
            sensor["interfaces"].append(sensor["interfaces"][0].copy())
    if change == "counter_reset":
        after["interfaces"][0]["received_packets"] = 9
    if change == "drop":
        after["interfaces"][0]["dropped_packets"] = 1
    if change == "unknown_type_change":
        after["interfaces"][0]["future"] = True
    original = deepcopy((before, after))
    assert routine_telemetry(before, after, **CONTEXT) is routine
    assert (before, after) == original
