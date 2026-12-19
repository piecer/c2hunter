"""Observation counters cover the entire worker input, independently of target selection."""

import json
from copy import deepcopy
from typing import Any

from c2hunter_worker.analysis import execute_analysis


def _input() -> dict[str, Any]:
    row = {
        "sensor_id": "s",
        "timestamp": "2026-01-01T00:00:00Z",
        "source_ip": "10.0.0.1",
        "destination_ip": "203.0.113.1",
        "source_port": 50000,
        "destination_port": 53,
        "protocol": "UDP",
        "direction": "OUTBOUND",
        "packet_count": 1,
        "total_bytes": 64,
        "duration_seconds": 0,
    }
    other = {**row, "destination_ip": "203.0.113.2"}
    return {
        "dataset_id": "test",
        "start_time": row["timestamp"],
        "end_time": "2026-01-01T00:00:10Z",
        "sensor_ids": ["s"],
        "internal_networks": ["10.0.0.0/8"],
        "analysis": {"module": "c2", "target_ip": row["destination_ip"]},
        "flow_records": [row, other],
        "c2_observation_version": "c2-observation-v1",
        "expected_c2_observations": {"rows": 33},
    }


def test_controller_totals_alone_cannot_create_observations() -> None:
    request = _input()
    assert "c2_observations" not in execute_analysis(request)


def test_worker_counts_all_rows_independently_of_controller_totals() -> None:
    request = _input()
    legacy = execute_analysis(request)
    assert "c2_observations" not in legacy
    request["flow_records"][1]["c2_observation"] = (
        '{"v":1,"kind":"PACKET","state":"COMPLETE","payload_packets":1,'
        '"bursts":[[0,0,1,28]],"parser":"HEADER","meta":["DNS_QUERY",1,0]}'
    )
    original = deepcopy(request)
    result = json.loads(json.dumps(execute_analysis(request)))
    assert result.pop("c2_observations") == {
        "version": "c2-observation-v1",
        "rows": 2,
        "legacy": 1,
        "packet": 1,
        "aggregate": 0,
        "complete": 1,
        "sampled": 0,
        "unsupported": 0,
        "limited": 0,
        "payload_packets": 1,
        "retained_packets": 1,
        "bursts": 1,
        "headers": 1,
        "incomplete": 0,
        "opaque": 0,
        "dns_queries": 1,
        "dns_responses": 0,
        "http_requests": 0,
        "http_responses": 0,
        "tls_clients": 0,
        "tls_servers": 0,
    }
    assert result == legacy
    assert request == original
