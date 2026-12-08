"""Independent C2 preparation: data normalization without runtime/admission ownership."""

import importlib
import importlib.util
import inspect
import subprocess
import sys
from copy import deepcopy
from datetime import UTC, datetime, timedelta

import pytest

from c2hunter_analysis.domain import AllowlistEntry
from c2hunter_analysis.scoring import score_candidates


def preparation():
    name = "c2hunter_analysis.c2_input"
    assert importlib.util.find_spec(name) is not None, "Shared C2 preparation module is missing"
    return importlib.import_module(name)


def test_preparation_import_does_not_load_upstream_runtimes() -> None:
    preparation()
    probe = """
import importlib.abc
import sys
blocked = {'c2hunter_controller', 'c2hunter_worker', 'fastapi', 'pydantic'}
class NoUpstream(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in blocked:
            raise AssertionError(fullname)
sys.meta_path.insert(0, NoUpstream())
from c2hunter_analysis.c2_input import normalize_flows
assert callable(normalize_flows)
"""
    result = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, timeout=15, check=False
    )
    assert result.returncode == 0, result.stderr


def test_flow_normalization_preserves_domain_fields_and_input() -> None:
    module = preparation()
    now = datetime(2026, 1, 2, tzinfo=UTC)
    row = {
        "sensor_id": "s1",
        "timestamp": now.isoformat(),
        "source_ip": "10.0.0.1",
        "destination_ip": "203.0.113.1",
        "protocol": "TCP",
        "direction": "OUTBOUND",
        "packet_sizes": [64, 128],
        "tcp_syn_only_observations": [{"offset_us": 5, "sequence": 7}, [8, 9]],
        "raw_packet_hex": "0011",
        "payload_sample_hex": "2233",
        "packet_evidence_complete": True,
        "icmp_quoted_flow": {"source_ip": "192.0.2.1"},
        "ddos_packet_evidence": {"events": []},
    }
    original = deepcopy(row)
    flow = module.normalize_flows([row], require_timestamp=True)[0]
    assert flow.timestamp == now
    assert flow.source_port is None and flow.destination_port is None
    assert flow.packet_sizes == (64, 128)
    assert flow.tcp_syn_only_observations == ((5, 7), (8, 9))
    assert row == original


def test_context_uses_explicit_time_and_copies_only_parameter_container() -> None:
    module = preparation()
    assert hasattr(module, "build_context"), "Shared context builder is missing"
    now = datetime(2026, 1, 2, tzinfo=UTC)
    signatures = [{"id": "signature"}]
    parameters = {"payload_signatures": signatures, "trusted_dns_servers": ["stale"]}
    entries = [
        AllowlistEntry("TRUSTED_DNS", "192.0.2.53", "current"),
        AllowlistEntry("TRUSTED_DNS", "192.0.2.54", "expired", expires_at=now),
        AllowlistEntry("TRUSTED_NTP", "192.0.2.123", "disabled", enabled=False),
        AllowlistEntry("TRUSTED_NTP", "192.0.2.124", "current"),
    ]
    context = module.build_context(
        dataset_id="data",
        start=now,
        end=now + timedelta(seconds=1),
        flows=[],
        selected_sensors=("s1",),
        internal_cidrs=("10.0.0.0/8",),
        parameters=parameters,
        allowlist=entries,
        now=now,
    )
    assert context.parameters == {
        "payload_signatures": signatures,
        "trusted_dns_servers": ["192.0.2.53"],
        "trusted_ntp_servers": ["192.0.2.124"],
    }
    assert context.parameters is not parameters
    assert context.parameters["payload_signatures"] is signatures
    assert parameters == {"payload_signatures": signatures, "trusted_dns_servers": ["stale"]}
    assert context.selected_sensors == ("s1",) and context.internal_cidrs == ("10.0.0.0/8",)


def test_scoring_option_defaults_match_the_scoring_entrypoint() -> None:
    module = preparation()
    assert hasattr(module, "scoring_options"), "Shared scoring option conversion is missing"
    options = module.scoring_options({})
    assert options["detector_weights"] == {}
    defaults = inspect.signature(score_candidates).parameters
    for key, value in options.items():
        if key != "detector_weights":
            assert value == defaults[key].default
    assert "minimum_samples" not in options  # Each adapter owns this compatibility decision.
    assert "traffic_profiles" not in options  # Computed by the caller after detectors run.


def test_scoring_options_preserve_conversions_and_do_not_modify_parameters() -> None:
    module = preparation()
    assert hasattr(module, "scoring_options"), "Shared scoring option conversion is missing"
    parameters = {
        "single_host_detection_enabled": 1,
        "high_volume_bytes_threshold": "19",
        "high_volume_packet_threshold": 21.9,
        "high_volume_penalty": "9",
        "high_volume_tcp_session_bytes_threshold": "22",
        "high_volume_tcp_session_packet_threshold": "23",
        "high_volume_tcp_session_score_cap": "11",
        "detector_weights": {17: "0.25", "periodic_beacon": 1.5},
    }
    original = deepcopy(parameters)
    assert module.scoring_options(parameters) == {
        "single_host_detection_enabled": False,
        "high_volume_bytes_threshold": 19,
        "high_volume_packet_threshold": 21,
        "high_volume_penalty": 9,
        "high_volume_tcp_session_bytes_threshold": 22,
        "high_volume_tcp_session_packet_threshold": 23,
        "high_volume_tcp_session_score_cap": 11,
        "detector_weights": {"17": 0.25, "periodic_beacon": 1.5},
    }
    assert parameters == original


@pytest.mark.parametrize("observations,expected", [(None, None), ([], ()), ([[1, 2]], ((1, 2),))])
def test_flow_observation_absence_is_distinct_from_observed_empty(observations, expected):
    now = datetime(2026, 1, 2, tzinfo=UTC)
    row = {
        "sensor_id": "s",
        "timestamp": now,
        "source_ip": "10.0.0.1",
        "destination_ip": "203.0.113.1",
        "protocol": "TCP",
        "direction": "OUTBOUND",
        "tcp_syn_only_observations": observations,
    }
    flow = preparation().normalize_flows([row], require_timestamp=False)[0]
    assert flow.timestamp is now
    assert flow.tcp_syn_only_observations == expected


@pytest.mark.parametrize("required,error", [(True, KeyError), (False, TypeError)])
def test_flow_missing_timestamp_preserves_error_kind(required, error):
    row = {
        "sensor_id": "s",
        "source_ip": "10.0.0.1",
        "destination_ip": "203.0.113.1",
        "protocol": "TCP",
        "direction": "OUTBOUND",
    }
    with pytest.raises(error, match="timestamp"):
        preparation().normalize_flows([row], require_timestamp=required)


def test_flow_timestamp_parser_is_supplied_by_the_adapter():
    seen = []
    now = datetime(2026, 1, 2, tzinfo=UTC)

    def parse(value):
        seen.append(value)
        return now

    row = {
        "sensor_id": "s",
        "timestamp": "adapter-owned-format",
        "source_ip": "10.0.0.1",
        "destination_ip": "203.0.113.1",
        "protocol": "TCP",
        "direction": "OUTBOUND",
    }
    flow = preparation().normalize_flows([row], require_timestamp=True, parse_timestamp=parse)[0]
    assert seen == ["adapter-owned-format"] and flow.timestamp is now
