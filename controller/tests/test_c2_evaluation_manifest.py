"""Closed offline evaluation input; labels never become detector input."""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from test_https_beacon_pipeline import PEER, request


def manifest_data() -> dict[str, Any]:
    job = request()
    job.pop("id")
    # Positive attribution explicitly exercises the producer's host-scoped mode.
    job["analysis"]["single_host_detection_enabled"] = True
    # The older worker-only fixture omits SYN totals on its SYN+ACK response.
    # Evaluation admits validated stored observations, not that inconsistent row.
    for row in job["flow_records"]:
        if row["direction"] == "INBOUND":
            row["tcp_syn_count"] = 1
    digest = hashlib.sha256(
        json.dumps(job, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()
    data = {
        "schema_version": "c2-evaluation-v1",
        "corpus_id": "unit-synthetic",
        "provenance": "SYNTHETIC",
        "source_description": "Generated protocol fixture, not operational ground truth",
        "license": "repository-test-fixture",
        "privacy": "SANITIZED",
        "cases": [
            {
                "case_id": "case-a",
                "split": "VALIDATION",
                "campaign_id": "campaign-a",
                "source_group": "capture-a",
                "source_sha256": digest,
                "host_epochs": {"10.0.0.1": "host-epoch-a"},
                "job": job,
                "episodes": [
                    {
                        "episode_id": "episode-a",
                        "host": "10.0.0.1",
                        "host_epoch": "host-epoch-a",
                        "sensor_id": "s1",
                        "peer": PEER,
                        "protocol": "TCP",
                        "service_port": 443,
                        "domain": None,
                        "start": job["start_time"],
                        "end": job["end_time"],
                        "label": "CONFIRMED_C2",
                        "oracle": "SYNTHETIC_SCENARIO",
                        "oracle_reference": "generated-fixture:beacon-a",
                    }
                ],
            }
        ],
    }
    declare_experiment(data)
    return data


def declare_experiment(data: dict[str, Any], *, local_publication: bool = False) -> None:
    """Explicit test-fixture preparation only; never refresh pins during replay."""
    from test_c2_evaluation_experiment import declaration

    from c2hunter_controller.c2_evaluation_experiment import case_binding
    from c2hunter_controller.c2_evaluation_manifest import EvaluationCase

    cases = [EvaluationCase.model_validate_json(json.dumps(case)) for case in data["cases"]]
    experiment = declaration()
    experiment["max_candidates"] = cases[0].job.analysis.max_candidates
    experiment["local_publication"] = local_publication
    experiment["cases"] = [case_binding(case).model_dump(mode="json") for case in cases]
    data["experiment"] = experiment


def prepared_manifest(data: dict[str, Any], *, local_publication: bool = False):
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    declare_experiment(data, local_publication=local_publication)
    return load_manifest(encode(data))


def encode(value: dict[str, Any]) -> bytes:
    return json.dumps(value).encode()


def test_accepts_closed_synthetic_manifest_without_mutating_input() -> None:
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    before = deepcopy(data)
    result = load_manifest(encode(data))
    assert result.corpus_id == "unit-synthetic"
    assert result.cases[0].episodes[0].label == "CONFIRMED_C2"
    assert data == before


def refresh_digest(case: dict[str, Any]) -> None:
    case["source_sha256"] = hashlib.sha256(
        json.dumps(case["job"], sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


@pytest.mark.parametrize("fault", ["digest", "epoch", "ip", "order", "oracle", "duplicate"])
def test_rejects_unbound_or_ambiguous_ground_truth(fault: str) -> None:
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    case = data["cases"][0]
    episode = case["episodes"][0]
    if fault == "digest":
        case["source_sha256"] = "0" * 64
    elif fault == "epoch":
        episode["host_epoch"] = "other"
    elif fault == "ip":
        episode["peer"] = "invalid-ip"
    elif fault == "order":
        episode["end"] = episode["start"]
    elif fault == "oracle":
        data["provenance"] = "OPERATIONAL_LABELED"
    else:
        duplicate = deepcopy(episode)
        duplicate["episode_id"] = "different-id"
        case["episodes"].append(duplicate)
    with pytest.raises(ValueError):
        load_manifest(encode(data))


@pytest.mark.parametrize("group", ["campaign_id", "source_group", "host_epochs", "observations"])
def test_rejects_group_leakage_across_splits(group: str) -> None:
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    other = deepcopy(data["cases"][0])
    other.update(case_id="other", split="CALIBRATION", campaign_id="other", source_group="other")
    other["episodes"][0]["episode_id"] = "other"
    if group != "host_epochs":
        other["host_epochs"]["10.0.0.1"] = "other"
        other["episodes"][0]["host_epoch"] = "other"
    if group != "observations":
        other["job"]["flow_records"][0]["total_bytes"] += 1
    if group in {"campaign_id", "source_group"}:
        other[group] = data["cases"][0][group]
    refresh_digest(other)
    data["cases"].append(other)
    with pytest.raises(ValueError, match="split"):
        load_manifest(encode(data))


def test_refuses_duplicate_json_keys_and_oversized_input() -> None:
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    encoded = encode(manifest_data())
    duplicate = encoded.replace(b'"schema_version":', b'"corpus_id":"hidden","schema_version":')
    with pytest.raises(ValueError, match="duplicate"):
        load_manifest(duplicate)
    with pytest.raises(ValueError, match="limit"):
        load_manifest(b" " * (4 * 1024 * 1024 + 1))


@pytest.mark.parametrize("fault", ["raw_payload", "timestamp", "module", "expired", "extra"])
def test_refuses_unsupported_jobs_before_evaluation(fault: str) -> None:
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    case = data["cases"][0]
    job = case["job"]
    if fault == "raw_payload":
        job["flow_records"][0]["raw_packet_hex"] = "abcd"
    elif fault == "timestamp":
        job["flow_records"][0]["timestamp"] = "2026-07-20T00:00:00"
    elif fault == "module":
        job["analysis"]["module"] = "ddos_attack"
    elif fault == "expired":
        job["allowlist"] = [
            {
                "type": "IP",
                "value": PEER,
                "description": "test",
                "expires_at": "2025-01-01T00:00:00Z",
            }
        ]
    else:
        job["endpoint"] = "https://example.test"
    refresh_digest(case)
    with pytest.raises(ValueError):
        load_manifest(encode(data))


def test_development_loader_rejects_holdout_before_observation_validation(monkeypatch) -> None:
    from c2hunter_controller import c2_evaluation_manifest as module

    data = manifest_data()
    data["cases"][0]["split"] = "FINAL_HOLDOUT"
    calls = []
    monkeypatch.setattr(module, "validate_observation", lambda row: calls.append(row))
    with pytest.raises(ValueError, match="holdout"):
        module.load_manifest(encode(data))
    assert calls == []


@pytest.mark.parametrize("field", ["packet_count", "total_bytes"])
@pytest.mark.parametrize("value", [2**53 + 1, 10**400])
def test_rejects_counts_outside_shadow_admission(field: str, value: int) -> None:
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    case = data["cases"][0]
    for row in case["job"]["flow_records"]:
        row[field] = value
    refresh_digest(case)
    with pytest.raises(ValueError):
        load_manifest(encode(data))


@pytest.mark.parametrize("field", ["packet_count", "total_bytes"])
def test_accepts_shadow_integer_ceiling_without_coercion(field: str) -> None:
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    case = data["cases"][0]
    case["job"]["flow_records"][0][field] = 2**53
    refresh_digest(case)
    loaded = load_manifest(encode(data))
    assert getattr(loaded.cases[0].job.flow_records[0], field) == 2**53
    assert loaded.cases[0].source_sha256 == case["source_sha256"]


@pytest.mark.parametrize("value", [2**53 + 1, 2**64 - 1])
def test_rejects_tcp_flag_values_outside_shadow_admission(value: int) -> None:
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    case = data["cases"][0]
    case["job"]["flow_records"][0]["tcp_flags"] = {"ack": value}
    refresh_digest(case)
    with pytest.raises(ValueError):
        load_manifest(encode(data))


@pytest.mark.parametrize(
    "timestamp",
    [
        "9999-12-31T23:59:59.999999Z",
        "0001-01-01T00:00:00+09:00",
        "9999-12-31T23:00:00-09:00",
    ],
)
def test_rejects_timestamp_without_shadow_interval_headroom(timestamp: str) -> None:
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    case = data["cases"][0]
    case["job"]["flow_records"][0].update(timestamp=timestamp, duration_seconds=0)
    refresh_digest(case)
    with pytest.raises(ValueError):
        load_manifest(encode(data))


@pytest.mark.parametrize("value", [-100, 65536, 10**400, True, 1.5, "64"])
def test_rejects_invalid_packet_sizes_without_discarding(value: Any) -> None:
    from c2hunter_controller.c2_evaluation import evaluate_manifest
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    case = data["cases"][0]
    for index, row in enumerate(case["job"]["flow_records"]):
        row["packet_sizes"] = []
        row["total_bytes"] = (100, 1000, 100, 1000, 100, 1000)[index // 2]
    refresh_digest(case)
    declare_experiment(data)
    control = evaluate_manifest(load_manifest(encode(data)), split="VALIDATION", ai_limit=1)
    assert control["metrics"]["candidate_recall"]["numerator"] == 0
    for row in case["job"]["flow_records"]:
        row["packet_sizes"] = [value, value]
    refresh_digest(case)
    with pytest.raises(ValueError):
        load_manifest(encode(data))


def test_packet_size_boundaries_preserve_values() -> None:
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    case = data["cases"][0]
    case["job"]["flow_records"][0]["packet_sizes"] = [0, 65535]
    refresh_digest(case)
    result = load_manifest(encode(data))
    assert result.cases[0].job.flow_records[0].packet_sizes == (0, 65535)
    assert result.cases[0].job.detector_input()["flow_records"][0]["packet_sizes"] == [0, 65535]


def packet_manifest_data(payload_length: Any = None) -> dict[str, Any]:
    """Real 36-packet PCAP producer, including ordinary SYN wire serialization."""
    # Also support the documented controller-only pytest selection.
    with pytest.MonkeyPatch.context() as imports:
        imports.syspath_prepend(str(Path(__file__).resolve().parents[2] / "analysis/tests"))
        from test_packet_beacons import packet_context

    from c2hunter_controller.c2_evaluation_experiment import case_binding
    from c2hunter_controller.c2_evaluation_manifest import EvaluationCase

    data = manifest_data()
    case = data["cases"][0]
    rows = []
    for flow in packet_context().flows:
        row = asdict(flow)
        row["timestamp"] = flow.timestamp.isoformat()
        if row["tcp_syn_only_observations"] is not None:
            row["tcp_syn_only_observations"] = [
                {"offset_us": offset, "sequence": sequence}
                for offset, sequence in row["tcp_syn_only_observations"]
            ]
        rows.append(row)
    case["job"]["flow_records"] = rows
    refresh_digest(case)
    declare_experiment(data)
    if payload_length is not None:
        # Construct matching pins from the validated control's exact model shape.
        # Deliberate model_copy bypass is fixture construction, never admission.
        model = EvaluationCase.model_validate_json(json.dumps(case))
        flows = []
        for raw, flow in zip(rows, model.job.flow_records, strict=True):
            if raw["payload_length"]:
                raw["payload_length"] = payload_length
                flow = flow.model_copy(update={"payload_length": payload_length})
            flows.append(flow)
        refresh_digest(case)
        model = model.model_copy(
            update={
                "source_sha256": case["source_sha256"],
                "job": model.job.model_copy(update={"flow_records": flows}),
            }
        )
        data["experiment"]["cases"] = [case_binding(model).model_dump(mode="json")]
    return data


@pytest.mark.parametrize("value", [2**53 + 1, 10**400])
def test_packet_payload_rejected_before_detector_admission(value: int, monkeypatch) -> None:
    from c2hunter_controller import jobs
    from c2hunter_controller.c2_evaluation import evaluate_manifest
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = packet_manifest_data(value)
    before = deepcopy(data)
    calls = []
    original = jobs.run_detectors

    def observed(*args, **kwargs):
        calls.append("detector")
        return original(*args, **kwargs)

    monkeypatch.setattr(jobs, "run_detectors", observed)
    with pytest.raises(ValueError):
        evaluate_manifest(load_manifest(encode(data)), split="VALIDATION", ai_limit=1)
    assert calls == []
    assert data == before


@pytest.mark.parametrize("value", [None, 0, 2**53])
def test_packet_payload_control_and_boundary_replay(value: int | None, monkeypatch) -> None:
    from c2hunter_controller import jobs
    from c2hunter_controller.c2_evaluation import evaluate_manifest
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = packet_manifest_data(value)
    before = deepcopy(data)
    loaded = load_manifest(encode(data))
    assert len(loaded.cases[0].job.flow_records) == 36
    loaded.experiment.validate_cases(loaded.cases)
    evidence = []
    original = jobs.run_detectors

    def observed(*args, **kwargs):
        result = original(*args, **kwargs)
        evidence.extend(result)
        return result

    monkeypatch.setattr(jobs, "run_detectors", observed)
    report = evaluate_manifest(loaded, split="VALIDATION", ai_limit=1)
    assert bool(evidence) is (value != 0)
    if value != 0:
        selected = [item for item in evidence if item.detector == "single_host_composite_beacon"]
        assert selected
        assert selected[0].metrics["event_count"] == 6
        assert selected[0].metrics["event_payload_coefficient_of_variation"] == 0
    assert [row.payload_length for row in loaded.cases[0].job.flow_records] == [
        row["payload_length"] for row in data["cases"][0]["job"]["flow_records"]
    ]
    assert report["model_calls"] == 0
    assert data == before


@pytest.mark.parametrize("value", [10**400, -(10**400)])
def test_detector_weight_overflow_is_admission_error(value: int, monkeypatch) -> None:
    from c2hunter_controller import jobs
    from c2hunter_controller.c2_evaluation import evaluate_manifest
    from c2hunter_controller.c2_evaluation_manifest import EvaluationCase, load_manifest

    data = manifest_data()
    case = data["cases"][0]
    case["job"]["analysis"]["detector_weights"]["periodic_beacon"] = value
    refresh_digest(case)
    calls = []
    original = jobs.run_detectors

    def observed(*args, **kwargs):
        calls.append("detector")
        return original(*args, **kwargs)

    monkeypatch.setattr(jobs, "run_detectors", observed)
    with pytest.raises(ValueError):
        EvaluationCase.model_validate_json(json.dumps(case))
    with pytest.raises(ValueError):
        evaluate_manifest(load_manifest(encode(data)), split="VALIDATION", ai_limit=1)
    assert calls == []
    assert case["job"]["analysis"]["detector_weights"]["periodic_beacon"] == value


@pytest.mark.parametrize("weights", [None, {}, {"periodic_beacon": 0}, {"periodic_beacon": 2}])
def test_analysis_defaults_and_weight_boundaries_unchanged(weights) -> None:
    from c2hunter_analysis.scoring import MAX_DETECTOR_WEIGHT

    from c2hunter_controller.c2_evaluation_manifest import load_manifest
    from c2hunter_controller.schemas import AnalysisParameters

    assert MAX_DETECTOR_WEIGHT == 2
    data = manifest_data()
    case = data["cases"][0]
    analysis = case["job"]["analysis"]
    if weights is None:
        analysis.pop("detector_weights", None)
    else:
        analysis["detector_weights"] = weights
    refresh_digest(case)
    actual = load_manifest(encode(data)).cases[0].job.analysis
    expected = AnalysisParameters.model_validate_json(json.dumps(analysis), strict=True)
    assert actual.model_dump(mode="json") == expected.model_dump(mode="json")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("payload_length", -1),
        ("payload_length", True),
        ("payload_length", 1.5),
        ("payload_length", "64"),
        ("payload_length", float("inf")),
        ("payload_length", float("nan")),
        ("average_packet_size", 65536),
        ("average_packet_size", 10**400),
        ("average_packet_size", float("nan")),
        ("payload_entropy", 9),
        ("payload_entropy", float("nan")),
        ("payload_printable_ratio", 2),
        ("payload_printable_ratio", float("inf")),
        ("duration_seconds", 31_536_001),
        ("duration_seconds", 10**400),
        ("packet_sizes", [10**400]),
        ("tcp_flags", {"ack": 10**400}),
        ("tcp_syn_count", 10**400),
        ("tcp_ack_count", 10**400),
        ("tcp_rst_count", 10**400),
        ("tcp_syn_only_count", 10**400),
        ("tcp_syn_ack_count", 10**400),
        ("tcp_ack_only_count", 10**400),
        ("tcp_syn_only_observations", [{"offset_us": 10**400, "sequence": 1}]),
        ("tcp_syn_only_observations", [{"offset_us": 0, "sequence": 10**400}]),
    ],
)
def test_packet_event_numeric_rejections_precede_detectors(field: str, value: Any, monkeypatch):
    from c2hunter_controller import jobs
    from c2hunter_controller.c2_evaluation import evaluate_manifest
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = packet_manifest_data()
    data["cases"][0]["job"]["flow_records"][0][field] = value
    calls = []
    original = jobs.run_detectors

    def observed(*args, **kwargs):
        calls.append("detector")
        return original(*args, **kwargs)

    monkeypatch.setattr(jobs, "run_detectors", observed)
    # Raw JSON may contain nonfinite tokens: numeric admission must reject
    # before digest verification, independently of declaration helpers.
    with pytest.raises(ValueError) as caught:
        evaluate_manifest(load_manifest(encode(data)), split="VALIDATION", ai_limit=1)
    assert "source digest mismatch" not in str(caught.value)
    assert calls == []


def test_packet_event_numeric_boundaries_preserve_wire_measurements() -> None:
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = packet_manifest_data()
    case = data["cases"][0]
    boundaries = {
        "average_packet_size": 65535,
        "payload_entropy": 8,
        "payload_printable_ratio": 1,
        "packet_sizes": [0, 65535],
        "duration_seconds": 31_536_000,
        "tcp_syn_only_observations": [{"offset_us": 31_536_000_000_000, "sequence": 2**32 - 1}],
    }
    case["job"]["flow_records"][0].update(boundaries)
    refresh_digest(case)
    declare_experiment(data)
    loaded = load_manifest(encode(data))
    loaded.experiment.validate_cases(loaded.cases)
    wire = loaded.cases[0].job.detector_input()["flow_records"][0]
    assert {field: wire[field] for field in boundaries} == boundaries


def independent_clone(case: dict[str, Any], split: str) -> dict[str, Any]:
    other = deepcopy(case)
    other.update(case_id="other", split=split, campaign_id="other", source_group="other")
    other["host_epochs"]["10.0.0.1"] = "other"
    other["episodes"][0].update(episode_id="other", host_epoch="other")
    return other


@pytest.mark.parametrize("split", ["VALIDATION", "CALIBRATION"])
@pytest.mark.parametrize(
    ("field", "default"),
    [
        ("attack_target_ip", None),
        ("packet_sizes", []),
        ("bidirectional", False),
        ("average_packet_size", None),
        ("tcp_syn_only_observations", None),
    ],
)
def test_default_equivalent_observations_are_not_independent(
    split: str, field: str, default: Any
) -> None:
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    case = data["cases"][0]
    case["job"]["flow_records"][0].pop(field, None)
    refresh_digest(case)
    other = independent_clone(case, split)
    other["job"]["flow_records"][0][field] = default
    refresh_digest(other)
    assert other["source_sha256"] != case["source_sha256"]
    data["cases"].append(other)
    message = "duplicate observations" if split == "VALIDATION" else "leakage across splits"
    with pytest.raises(ValueError, match=message):
        load_manifest(encode(data))


@pytest.mark.parametrize("split", ["VALIDATION", "CALIBRATION"])
def test_timezone_equivalent_observations_are_not_independent(split: str) -> None:
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    case = data["cases"][0]
    other = independent_clone(case, split)
    rows = [(row, "timestamp") for row in other["job"]["flow_records"]]
    rows.extend((other["job"], key) for key in ("start_time", "end_time"))
    rows.extend((other["episodes"][0], key) for key in ("start", "end"))
    for row, key in rows:
        row[key] = (
            datetime.fromisoformat(row[key]).astimezone(timezone(timedelta(hours=9))).isoformat()
        )
    other["job"]["flow_records"].reverse()
    refresh_digest(other)
    assert other["source_sha256"] != case["source_sha256"]
    # Semantic identity must not rewrite the exact-input digest or detector input.
    data["cases"] = [other]
    loaded = load_manifest(encode(data))
    assert loaded.cases[0].source_sha256 == other["source_sha256"]
    assert loaded.cases[0].job.detector_input()["flow_records"][0]["timestamp"].endswith("+09:00")
    data["cases"] = [case, other]
    message = "duplicate observations" if split == "VALIDATION" else "leakage across splits"
    with pytest.raises(ValueError, match=message):
        load_manifest(encode(data))


@pytest.mark.parametrize("field", ["packet_count", "total_bytes", "duration_seconds"])
def test_measurement_missingness_is_not_filled_for_admission(field: str) -> None:
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    case = data["cases"][0]
    case["job"]["flow_records"][0].pop(field)
    refresh_digest(case)
    with pytest.raises(ValueError):
        load_manifest(encode(data))


@pytest.mark.parametrize("field", ["average_packet_size", "payload_length"])
def test_unknown_measurement_is_distinct_from_explicit_zero(field: str) -> None:
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    case = data["cases"][0]
    case["job"]["flow_records"][0].pop(field, None)
    refresh_digest(case)
    other = independent_clone(case, "CALIBRATION")
    other["job"]["flow_records"][0][field] = 0
    refresh_digest(other)
    data["cases"].append(other)
    loaded = load_manifest(encode(data))
    assert len(loaded.cases) == 2
    assert field not in loaded.cases[0].job.detector_input()["flow_records"][0]
    assert loaded.cases[1].job.detector_input()["flow_records"][0][field] == 0


def test_unobserved_syn_list_is_distinct_from_observed_empty_list() -> None:
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    case = data["cases"][0]
    row = case["job"]["flow_records"][0]
    row["tcp_syn_only_count"] = 0
    row.pop("tcp_syn_only_observations", None)
    refresh_digest(case)
    other = independent_clone(case, "CALIBRATION")
    other["job"]["flow_records"][0]["tcp_syn_only_observations"] = []
    refresh_digest(other)
    data["cases"].append(other)
    loaded = load_manifest(encode(data))
    assert loaded.cases[0].job.flow_records[0].tcp_syn_only_observations is None
    assert loaded.cases[1].job.flow_records[0].tcp_syn_only_observations == []


def test_duplicate_source_is_not_an_independent_case() -> None:
    from c2hunter_controller.c2_evaluation_manifest import load_manifest

    data = manifest_data()
    duplicate = deepcopy(data["cases"][0])
    duplicate["case_id"] = "repeated"
    data["cases"].append(duplicate)
    with pytest.raises(ValueError, match="duplicate observations"):
        load_manifest(encode(data))
