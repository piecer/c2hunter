"""Characterize adapter-specific C2 input contracts before sharing preparation."""

from copy import deepcopy
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from c2hunter_worker import analysis as worker

from c2hunter_controller import jobs

NOW = datetime(2026, 1, 2, tzinfo=UTC)
PACKET_FIELDS = (
    "raw_packet_hex",
    "payload_sample_hex",
    "tcp_sequence",
    "tcp_acknowledgment",
    "tcp_window",
    "transport_payload_length",
    "transport_payload_packet_count",
    "ip_ttl",
    "capture_interface_id",
    "packet_evidence_complete",
    "icmp_type",
    "icmp_code",
    "icmp_error",
    "icmp_quoted_flow",
    "ddos_packet_evidence",
)


class FixedClock(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW

    @classmethod
    def fromisoformat(cls, value):
        return datetime.fromisoformat(value)


def payload():
    return {
        "dataset_id": "preparation",
        "start_time": NOW.isoformat(),
        "end_time": (NOW + timedelta(hours=1)).isoformat(),
        "sensor_ids": ["s1"],
        "internal_networks": ["10.0.0.0/8"],
        "analysis": {"periodicity_min_samples": 7, "minimum_candidate_score": 0},
        "payload_signatures": [{"id": "signature", "pattern": "beacon"}],
        "flow_records": [
            {
                "sensor_id": "s1",
                "timestamp": NOW.isoformat(),
                "source_ip": "10.0.0.1",
                "destination_ip": "203.0.113.4",
                "protocol": "UDP",
                "direction": "OUTBOUND",
                "packet_sizes": [10, 20],
                **{name: "packet-only" for name in PACKET_FIELDS},
            }
        ],
        "allowlist": [
            {
                "type": "TRUSTED_DNS",
                "value": "192.0.2.53",
                "description": "trusted",
                "enabled": True,
            },
            {
                "type": "TRUSTED_DNS",
                "value": "192.0.2.54",
                "description": "expired",
                "enabled": True,
                "expires_at": NOW.isoformat(),
            },
            {
                "type": "TRUSTED_NTP",
                "value": "192.0.2.123",
                "description": "trusted",
                "enabled": True,
            },
            {
                "type": "TRUSTED_NTP",
                "value": "192.0.2.124",
                "description": "disabled",
                "enabled": False,
            },
        ],
    }


def observe(monkeypatch, adapter, *, change_parameters=False):
    calls = {}
    module = jobs if adapter == "controller" else worker
    monkeypatch.setattr(module, "datetime", FixedClock)
    monkeypatch.delenv("C2HUNTER_CUSTOM_DETECTORS_DIR", raising=False)
    registry = object()
    monkeypatch.setattr(module, "_DETECTOR_REGISTRY", SimpleNamespace(get=lambda path: registry))

    def detectors(context, *, detectors):
        assert detectors is registry
        calls["context"] = context
        if change_parameters:
            context.parameters["high_volume_penalty"] = 17
        return []

    def score(evidence, **options):
        assert evidence == []
        calls["options"] = options
        return []

    monkeypatch.setattr(module, "run_detectors", detectors)
    monkeypatch.setattr(module, "score_candidates", score)
    return calls


def invoke(adapter, value):
    if adapter == "controller":
        return jobs.evaluate_candidates(value, value.get("allowlist"))
    return worker.execute_analysis(value)


@pytest.mark.parametrize("adapter", ["controller", "worker"])
def test_adapter_preparation_preserves_context_and_raw_input(monkeypatch, adapter):
    calls = observe(monkeypatch, adapter)
    value = payload()
    original = deepcopy(value)
    invoke(adapter, value)
    context = calls["context"]
    assert context.dataset_id == "preparation"
    assert context.start == NOW and context.end == NOW + timedelta(hours=1)
    assert context.selected_sensors == ("s1",)
    assert context.internal_cidrs == ("10.0.0.0/8",)
    assert context.parameters == {
        **value["analysis"],
        "payload_signatures": value["payload_signatures"],
        "trusted_dns_servers": ["192.0.2.53"],
        "trusted_ntp_servers": ["192.0.2.123"],
    }
    assert context.parameters["payload_signatures"] is not value["payload_signatures"]
    assert context.parameters["payload_signatures"][0] is value["payload_signatures"][0]
    flow = context.flows[0]
    assert flow.timestamp == NOW
    assert flow.source_port is None and flow.destination_port is None
    assert flow.packet_sizes == (10, 20)
    assert flow.tcp_syn_only_observations is None
    assert calls["options"]["minimum_samples"] == 7
    assert calls["options"]["allowlist"][0].value == "192.0.2.53"
    assert value == original


@pytest.mark.parametrize("adapter", ["controller", "worker"])
def test_adapter_scoring_observes_same_parameter_mapping_as_custom_detector(monkeypatch, adapter):
    calls = observe(monkeypatch, adapter, change_parameters=True)
    value = payload()
    invoke(adapter, value)
    assert calls["context"].parameters["high_volume_penalty"] == 17
    assert calls["options"]["high_volume_penalty"] == 17
    assert "high_volume_penalty" not in value["analysis"]


@pytest.mark.parametrize("missing", ["flow_records", "sensor_ids", "internal_networks", "analysis"])
def test_required_controller_keys_remain_optional_for_worker(monkeypatch, missing):
    value = payload()
    del value[missing]
    observe(monkeypatch, "controller")
    with pytest.raises(KeyError) as failure:
        invoke("controller", value)
    assert failure.value.args == (missing,)
    calls = observe(monkeypatch, "worker")
    invoke("worker", value)
    assert "context" in calls


def test_minimum_samples_remains_required_only_after_controller_detector_execution(monkeypatch):
    value = payload()
    del value["analysis"]["periodicity_min_samples"]
    calls = observe(monkeypatch, "controller")
    with pytest.raises(KeyError, match="periodicity_min_samples"):
        invoke("controller", value)
    assert "context" in calls and "options" not in calls
    calls = observe(monkeypatch, "worker")
    invoke("worker", value)
    assert calls["options"]["minimum_samples"] == 1


def test_missing_flow_timestamp_retains_adapter_specific_exception(monkeypatch):
    value = payload()
    del value["flow_records"][0]["timestamp"]
    observe(monkeypatch, "controller")
    with pytest.raises(KeyError, match="timestamp"):
        invoke("controller", value)
    observe(monkeypatch, "worker")
    with pytest.raises(TypeError, match="timestamp"):
        invoke("worker", value)


def test_worker_only_keeps_time_and_dataset_string_coercion(monkeypatch):
    value = payload()
    value["dataset_id"] = 17
    value["start_time"] = NOW
    value["end_time"] = NOW + timedelta(hours=1)
    calls = observe(monkeypatch, "worker")
    invoke("worker", value)
    assert calls["context"].dataset_id == "17"
    observe(monkeypatch, "controller")
    with pytest.raises(TypeError):
        invoke("controller", value)
    value["start_time"] = NOW.isoformat()
    value["end_time"] = (NOW + timedelta(hours=1)).isoformat()
    calls = observe(monkeypatch, "controller")
    invoke("controller", value)
    assert calls["context"].dataset_id == 17


@pytest.mark.parametrize("adapter", ["controller", "worker"])
def test_unrecognized_flow_field_is_not_silently_discarded(monkeypatch, adapter):
    value = payload()
    value["flow_records"][0]["unexpected"] = True
    observe(monkeypatch, adapter)
    with pytest.raises(TypeError, match="unexpected"):
        invoke(adapter, value)


@pytest.mark.parametrize("adapter", ["controller", "worker"])
def test_adapters_use_shared_flow_preparation(monkeypatch, adapter):
    from c2hunter_analysis.c2_input import normalize_flows

    observe(monkeypatch, adapter)
    module = jobs if adapter == "controller" else worker
    calls = []

    def prepared(records, **options):
        calls.append(options["require_timestamp"])
        return normalize_flows(records, **options)

    monkeypatch.setattr(module, "normalize_flows", prepared, raising=False)
    invoke(adapter, payload())
    assert calls == [adapter == "controller"]


@pytest.mark.parametrize("adapter", ["controller", "worker"])
def test_adapters_use_shared_context_builder_with_call_time_clock(monkeypatch, adapter):
    from c2hunter_analysis.c2_input import build_context

    observed = observe(monkeypatch, adapter)
    module = jobs if adapter == "controller" else worker
    calls = []

    def prepared(**values):
        context = build_context(**values)
        calls.append((values["now"], context))
        return context

    monkeypatch.setattr(module, "build_context", prepared, raising=False)
    invoke(adapter, payload())
    assert calls == [(NOW, observed["context"])]


@pytest.mark.parametrize("adapter", ["controller", "worker"])
def test_adapters_share_scoring_options_without_moving_the_scoring_call(monkeypatch, adapter):
    from c2hunter_analysis import c2_input

    observed = observe(monkeypatch, adapter, change_parameters=True)
    module = jobs if adapter == "controller" else worker
    calls = []

    def prepared(parameters):
        calls.append(parameters)
        return c2_input.scoring_options(parameters)

    monkeypatch.setattr(module, "scoring_options", prepared, raising=False)
    invoke(adapter, payload())
    assert len(calls) == 1
    assert calls[0] is observed["context"].parameters
    assert observed["options"]["high_volume_penalty"] == 17


def test_shared_numeric_defaults_match_request_schema_without_importing_it_into_analysis():
    from c2hunter_analysis.c2_input import scoring_options

    from c2hunter_controller.schemas import AnalysisParameters

    values = AnalysisParameters().model_dump(mode="json")
    for name, value in scoring_options({}).items():
        if name != "detector_weights":
            assert values[name] == value
