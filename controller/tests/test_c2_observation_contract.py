"""Sensor observation contract. Synthetic edits are not Go producer evidence."""

import hashlib
import json
from pathlib import Path

import pytest
from c2hunter_analysis import protocol_observations as contract
from c2hunter_analysis.c2_input import normalize_flows
from pydantic import ValidationError
from test_durable_pipeline import job_payload

from c2hunter_controller.c2_evaluation_manifest import EvaluationFlowRecord
from c2hunter_controller.config import Settings
from c2hunter_controller.flow_batch_delivery import decode_delivery_batch
from c2hunter_controller.local_analysis_runtime import LocalAnalysisRuntime
from c2hunter_controller.queueing import MemoryControllerQueue
from c2hunter_controller.repositories import MemoryRepository
from c2hunter_controller.schemas import AnalysisJobCreate, FlowRecord

WIRE = Path(__file__).parent / "fixtures/flow_batch_delivery/go-wire-v1.json"


def observation(**changes):
    fields = {
        "v": 1,
        "kind": "AGGREGATE",
        "state": "COMPLETE",
        "payload_packets": 2,
        "bursts": [[0, 1500, 2, 6]],
        "parser": "INCOMPLETE",
        "meta": [],
    }
    return json.dumps({**fields, **changes}, separators=(",", ":"))


def delivery(**changes):
    raw = json.loads(WIRE.read_bytes())
    raw["records"][0].update(changes)
    body = json.dumps(raw).encode()
    return decode_delivery_batch(
        body,
        hashlib.sha256(body).hexdigest(),
        expected_sensor_id="sensor-a",
        max_body_bytes=len(body),
        preserve_capture_time=True,
    )


def test_preserve_bounded_aggregate_without_inventing_legacy_evidence():
    legacy = delivery()
    wire = observation()
    current = delivery(c2_observation=wire)
    old = json.loads(legacy.projected_records[0])
    new = json.loads(current.projected_records[0])
    assert "c2_observation" not in old
    assert new == {**old, "c2_observation": wire}
    assert current.storage_sha256 != legacy.storage_sha256
    old_flow, new_flow = normalize_flows([old, new], require_timestamp=True)
    assert getattr(old_flow, "c2_observation", None) is None
    assert new_flow.c2_observation == wire
    assert new_flow.packet_sizes == old_flow.packet_sizes == (60, 61)
    assert new_flow.tcp_syn_only_observations == old_flow.tcp_syn_only_observations


@pytest.mark.parametrize("model", [FlowRecord, EvaluationFlowRecord])
@pytest.mark.parametrize(
    "changes", [{}, {"c2_observation": observation()}], ids=["legacy", "tagged"]
)
def test_flow_strict_json_projection(model, changes):
    wire = delivery(**changes).projected_records[0]
    row = json.loads(wire)
    flow = model.model_validate_json(wire, strict=True)
    assert flow == model.model_validate(row)
    assert flow.packet_sizes == (60, 61)
    assert flow.timestamp.microsecond == 123456
    assert flow.model_dump(mode="json", exclude_unset=True) == {
        **row,
        "timestamp": "2026-12-18T00:00:00.123456-07:00",
    }
    assert ("c2_observation" in flow.model_dump()) == bool(changes)

    with pytest.raises(ValidationError) as exc:
        model.model_validate(row, strict=True)
    assert {("timestamp",), ("packet_sizes",)} <= {e["loc"] for e in exc.value.errors()}


def test_job_strict_json_preflight_preserves_flow_wire_types():
    rows = [
        json.loads(delivery().projected_records[0]),
        json.loads(delivery(c2_observation=observation()).projected_records[0]),
    ]
    body = {**job_payload(), "flow_records": rows}
    job = AnalysisJobCreate.model_validate_json(json.dumps(body), strict=True)
    assert job.flow_records == [FlowRecord.model_validate(row) for row in rows]


@pytest.mark.parametrize("model", [FlowRecord, EvaluationFlowRecord])
@pytest.mark.parametrize(
    "changes",
    [
        {"timestamp": 1_700_000_000},
        {"timestamp": "2026-12-18"},
        {"packet_sizes": ["60", 61]},
        {"packet_count": "2"},
        {"c2_observation": observation(), "packet_sizes": [60, True]},
    ],
)
def test_flow_strict_json_rejects_lax_coercion(model, changes):
    row = {**json.loads(delivery().projected_records[0]), **changes}
    wire = json.dumps(row)
    assert model.model_validate_json(wire) == model.model_validate(row)
    with pytest.raises(ValidationError):
        model.model_validate_json(wire, strict=True)


@pytest.mark.parametrize("model", [FlowRecord, EvaluationFlowRecord])
@pytest.mark.parametrize(
    "changes",
    [
        {"c2_observation": observation(), "duration_seconds": 0},
        {"c2_observation": None},
        {"c2_observation": "{}"},
        {"c2_observation": observation().replace('"v":1', '"v":1,"v":1')},
        {"c2_observation": observation(payload_packets=3)},
        {"c2_observation": "x" * 4001},
    ],
)
def test_flow_strict_json_rejects_invalid_projection(model, changes):
    row = json.loads(delivery().projected_records[0])
    with pytest.raises(ValidationError):
        model.model_validate_json(json.dumps({**row, **changes}), strict=True)


@pytest.mark.parametrize("model", [FlowRecord, EvaluationFlowRecord])
@pytest.mark.parametrize("changes", [{"packet_count": "2"}, {"source_port": True}])
def test_observation_checks_raw_parent_before_coercion(model, changes):
    row = json.loads(delivery().projected_records[0])
    row.update(changes)
    legacy = model.model_validate(row)
    assert legacy.packet_count == 2
    assert model.model_validate_json(json.dumps(row)) == legacy
    row["c2_observation"] = observation()
    with pytest.raises(ValidationError, match="invalid C2 observation"):
        model.model_validate(row)
    with pytest.raises(ValidationError, match="invalid C2 observation"):
        model.model_validate_json(json.dumps(row))


@pytest.mark.parametrize(
    "sidecar",
    [
        None,
        observation(v=True),
        observation(v=2),
        observation(extra=1),
        observation() + " ",
        observation().replace('"v":1', '"v":2,"v":1'),
        observation(payload_packets=2.0),
        observation(payload_packets=3),
        observation(state="SAMPLED"),
        observation(state="UNSUPPORTED"),
        observation(kind="PACKET"),
        observation(bursts=[[0, 1501, 2, 6]]),
        observation(bursts=[[1, 0, 2, 6]]),
        observation(bursts=[[0, 0, 1, 2], [1000, 1000, 1, 4]]),
        observation(bursts=[[False, 1500, 2, 6]]),
        observation(bursts=[[0, 1500, 2, 1]]),
        observation(bursts=[[0, 1500, 2, 122]]),
        observation(bursts=[]),
        observation(parser="NONE"),
        observation(parser="HEADER", meta=["DNS_QUERY", 1, 0]),
        observation(parser="HEADER", meta=["TLS_CLIENT_HELLO", 9, 0]),
        observation(parser="HEADER", meta=["TLS_SERVER_HELLO", True, 0]),
        observation(parser="HEADER", meta=["TLS_SERVER_HELLO", 3, 0, "private"]),
        observation(parser="INCOMPLETE", meta=["TLS_SERVER_HELLO", 3, 0]),
        observation(parser="HEADER", meta=["UNKNOWN", 0, 0]),
        "[" * 1900 + "]" * 1900,
        "x" * 4001,
    ],
    ids=lambda val: str(len(val)) if isinstance(val, str) else None,
)
def test_malformed_sidecar_never_silently_becomes_legacy(sidecar):
    row = json.loads(delivery().projected_records[0])
    row["c2_observation"] = sidecar
    with pytest.raises(ValueError):
        FlowRecord.model_validate(row)
    with pytest.raises(ValueError):
        normalize_flows([row], require_timestamp=True)


@pytest.mark.parametrize(
    "port,wire",
    [
        (443, observation(parser="HEADER", meta=["TLS_CLIENT_HELLO", 3, 0])),
        (443, observation(parser="UNSUPPORTED")),
        (9000, observation(parser="INCOMPLETE")),
        (80, observation(bursts=[[0, 0, 2, 17]], parser="HEADER", meta=["HTTP_REQUEST", 7, 0])),
    ],
    ids=["short-tls", "opaque-on-tls", "no-service", "short-patch"],
)
def test_delivery_rejects_impossible_first_payload_claims(port, wire):
    with pytest.raises(ValueError, match="invalid C2 observation"):
        delivery(destination_port=port, c2_observation=wire)


@pytest.mark.parametrize(
    "meta",
    [
        ["TLS_CLIENT_HELLO", None, 0],
        ["TLS_CLIENT_HELLO", True, 0],
        ["TLS_CLIENT_HELLO", 3, None],
        ["TLS_CLIENT_HELLO", 3, False],
        ["TLS_CLIENT_HELLO", 5, 0],
        ["HTTP_REQUEST", 1, 0],
    ],
)
def test_header_still_requires_typed_matching_metadata_when_length_fits(meta):
    wire = observation(bursts=[[0, 1500, 2, 44]], parser="HEADER", meta=meta)
    with pytest.raises(ValueError):
        delivery(c2_observation=wire)


def test_packet_is_not_a_live_aggregate_and_unknown_is_not_zero():
    wire = observation(kind="PACKET", payload_packets=0, bursts=[], parser="NONE")
    changes = dict(
        packet_count=1,
        duration_seconds=0,
        transport_payload_packet_count=0,
        tcp_ack_only_count=0,
        tcp_ack_count=0,
        c2_observation=wire,
    )
    row = {**json.loads(delivery().projected_records[0]), **changes}
    row["tcp_flags"] = None
    assert FlowRecord.model_validate(row).model_dump()["c2_observation"] == wire
    with pytest.raises(ValueError, match="AGGREGATE"):
        delivery(**changes, tcp_flags=None)
    for state in ["UNSUPPORTED", "LIMIT"]:
        missing = observation(
            kind="PACKET", state=state, payload_packets=None, bursts=[], parser="UNSUPPORTED"
        )
        admitted = FlowRecord.model_validate({**row, "c2_observation": missing})
        assert admitted.c2_observation == missing


def test_tagged_records_charge_before_extra_decode_and_stop_at_first_excess():
    row = json.loads(delivery(c2_observation=observation()).projected_records[0])
    old = json.loads(delivery().projected_records[0])
    assert len(normalize_flows([row] * 4096 + [old], require_timestamp=True)) == 4097

    def unbounded():
        yield from [row] * 4097
        pytest.fail("read past the first over-budget record")

    with pytest.raises(ValueError, match="budget"):
        normalize_flows(unbounded(), require_timestamp=True)


def test_batch_observation_budget_is_checked_before_model_projection(monkeypatch):
    raw = json.loads(WIRE.read_bytes())
    raw["records"][0]["c2_observation"] = observation()
    raw["records"] *= 4097
    body = json.dumps(raw).encode()
    monkeypatch.setattr(
        "c2hunter_controller.flow_batch_delivery.FlowBatchCreate.model_validate",
        lambda *_: pytest.fail("model admission before batch budget"),
    )
    with pytest.raises(ValueError, match="budget"):
        decode_delivery_batch(
            body,
            hashlib.sha256(body).hexdigest(),
            expected_sensor_id="sensor-a",
            max_body_bytes=len(body),
        )


def test_byte_and_integer_budgets_are_cumulative_not_per_record():
    bursts = [[i * 50001, i * 50001, 1, 3] for i in range(128)]
    row = json.loads(delivery().projected_records[0])
    row.update(
        c2_observation=observation(bursts=bursts, payload_packets=128),
        duration_seconds=7,
        packet_count=128,
        transport_payload_packet_count=128,
        total_bytes=128 * 60,
    )
    limit = (1 << 20) // (len(row["c2_observation"]) + 64)
    assert len(normalize_flows([row] * limit, require_timestamp=True)) == limit
    with pytest.raises(ValueError, match="budget"):
        normalize_flows([row] * (limit + 1), require_timestamp=True)
    row.update(
        c2_observation=observation(state="SAMPLED", payload_packets=2**47),
        packet_count=2**47,
        total_bytes=60 * 2**47,
        transport_payload_packet_count=2**47,
    )
    assert len(normalize_flows([row] * 63, require_timestamp=True)) == 63
    with pytest.raises(ValueError, match="budget"):
        normalize_flows([row] * 64, require_timestamp=True)


def test_new_observations_require_explicit_opt_in(monkeypatch):
    monkeypatch.delenv("C2HUNTER_C2_OBSERVATIONS_ENABLED", raising=False)
    assert not getattr(Settings(environment="test"), "c2_observations_enabled", False)
    monkeypatch.setenv("C2HUNTER_C2_OBSERVATIONS_ENABLED", "true")
    assert getattr(Settings(environment="test"), "c2_observations_enabled", False) is True


@pytest.mark.parametrize("over_budget", [False, True])
def test_local_recovery_never_logs_a_malformed_observation(tmp_path, caplog, over_budget):
    repo = MemoryRepository()
    row = json.loads(delivery().projected_records[0])
    marker = "SENSITIVE_SENTINEL"
    row["c2_observation"] = observation() if over_budget else marker
    count = 4097 if over_budget else 1
    repo.save_job(
        {
            "id": "recovery",
            "status": "ANALYZING",
            "dataset_id": "dataset",
            "flow_count": count,
            "packet_count": 2 * count,
            "flow_records": [row] * count,
        }
    )
    queued = []
    rt = LocalAnalysisRuntime(
        MemoryControllerQueue(), repo, lambda: False, queued.append, tmp_path / "h", queued.append
    )
    try:
        rt.recovery_ids.append("recovery")
        rt.recover_one()
        assert not queued, "invalid persisted rows reached the worker queue"
        assert rt.pending is not None and rt.pending["status"] == "ERROR"
        assert marker not in caplog.text and marker not in repr(rt.pending)
        assert not any(item.exc_info for item in caplog.records)
    finally:
        rt.coordinator.shutdown()
        repo.close()


def test_summary_of_mixed_observations_preserves_unknown_and_sampled_counts():
    old = json.loads(delivery().projected_records[0])
    wires = [
        observation(bursts=[[0, 1500, 2, 44]], parser="HEADER", meta=["TLS_CLIENT_HELLO", 3, 0]),
        observation(state="SAMPLED", bursts=[[0, 0, 1, 3]]),
        observation(parser="UNSUPPORTED"),
        observation(state="LIMIT", parser="UNSUPPORTED", bursts=[], payload_packets=None),
        observation(state="UNSUPPORTED", parser="UNSUPPORTED", bursts=[], payload_packets=None),
    ]
    records = [old, *[{**old, "c2_observation": wire} for wire in wires]]
    # A 43-byte hello followed by one byte; the opaque payload is off-service.
    records[1].update(
        payload_length=43, packet_sizes=[60, 98], total_bytes=158, average_packet_size=79
    )
    records[3]["destination_port"] = 9000
    flows = normalize_flows(records, require_timestamp=True)
    assert contract.summarize_records([old]) is None
    assert contract.summarize_observations(flows[:1]) is None
    expected = {
        "version": "c2-observation-v1",
        "rows": 6,
        "legacy": 1,
        "packet": 0,
        "aggregate": 5,
        "complete": 2,
        "sampled": 1,
        "unsupported": 1,
        "limited": 1,
        "payload_packets": 6,
        "retained_packets": 5,
        "bursts": 3,
        "headers": 1,
        "incomplete": 1,
        "opaque": 1,
        "dns_queries": 0,
        "dns_responses": 0,
        "http_requests": 0,
        "http_responses": 0,
        "tls_clients": 1,
        "tls_servers": 0,
    }
    assert contract.summarize_records(iter(records)) == expected
    assert contract.summarize_observations(flows) == expected


def test_cyclic_sidecar_and_wrong_row_shape_are_not_silent_absence():
    row = json.loads(delivery().projected_records[0])
    row["c2_observation"] = row
    with pytest.raises(ValueError):
        FlowRecord.model_validate(row)
    with pytest.raises(ValueError):
        normalize_flows([row], require_timestamp=True)
    with pytest.raises(ValueError):
        contract.summarize_records([row])
    records = []
    records.append(records)
    with pytest.raises(ValueError):
        contract.summarize_records(records)


def test_oversized_inner_value_rejected_before_json_decode(monkeypatch):
    row = json.loads(delivery().projected_records[0])
    row["c2_observation"] = "x" * 4001
    with monkeypatch.context() as patch:
        patch.setattr(json, "loads", lambda *_: pytest.fail("decoded an oversized sidecar"))
        with pytest.raises(ValueError):
            contract.record_observation(row)


def test_exact_inner_length_and_burst_boundaries_are_independent():
    row = json.loads(delivery().projected_records[0])
    offsets = [10**10 + index * 50001 for index in range(128)]
    events = [[t, t, 1, 10 if idx < 50 else 1] for idx, t in enumerate(offsets)]
    row.update(
        packet_count=128,
        transport_payload_packet_count=128,
        total_bytes=8192,
        duration_seconds=10007,
        c2_observation=observation(payload_packets=128, bursts=events),
    )
    value = row["c2_observation"]
    assert len(value) == 4000
    assert len(json.dumps({"c2_observation": value})) <= len(value) + 64 <= 4096
    assert len(contract.record_observation(row).bursts) == 128
    events[50][-1] = 10
    row["c2_observation"] = observation(payload_packets=128, bursts=events)
    assert len(row["c2_observation"]) == 4001
    with pytest.raises(ValueError):
        contract.record_observation(row)
    events = [[i * 50001, i * 50001, 1, 1] for i in range(129)]
    row.update(
        packet_count=129,
        transport_payload_packet_count=129,
        c2_observation=observation(payload_packets=129, bursts=events),
    )
    assert len(row["c2_observation"]) < 4000
    with pytest.raises(ValueError):
        contract.record_observation(row)


def test_job_input_rejects_observation_overflow_before_hydrating_rows(monkeypatch):
    row = json.loads(delivery(c2_observation=observation()).projected_records[0])
    body = {**job_payload(), "flow_records": [row] * 4097}
    monkeypatch.setattr(
        "c2hunter_controller.schemas.record_observation",
        lambda *_: pytest.fail("per-record validation before dataset admission"),
    )
    with pytest.raises(ValueError, match="budget"):
        AnalysisJobCreate.model_validate(body)
