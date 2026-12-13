"""Wire output and first rejection of the DDoS validators at 0855558."""

import hashlib
import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from c2hunter_controller import schemas
from c2hunter_controller.schemas import DDoSAttackReport, DDoSFinding

_FIXTURES = Path(__file__).resolve().parents[2] / "web/tests/fixtures"
_REPORTS: dict[tuple[int, str], dict[str, Any]] = {
    (1, "tcp_syn_inbound"): json.loads((_FIXTURES / "ddos-report-contract-v1.json").read_bytes())
}
for version, suffix in ((2, "-v2"), (3, "-v3"), (4, "")):
    scenarios = json.loads((_FIXTURES / f"ddos-report-scenarios{suffix}.json").read_bytes())
    for name, report in scenarios.items():
        _REPORTS[version, name] = report


@pytest.mark.parametrize(
    ("model", "digest"),
    [
        (DDoSFinding, "960070067129eea9d96c2445ca3cda69010cc4c6c9f831227a85aaca1a57fc23"),
        (DDoSAttackReport, "1c43c9bda1017c3346e42fac4753c5e648f2530b0a545a561fba705d24b3b72a"),
    ],
)
def test_model_schema(model: type[DDoSFinding] | type[DDoSAttackReport], digest: str) -> None:
    # These models are not components of the controller OpenAPI snapshot.
    for schema in (model.model_json_schema(), model.model_json_schema(mode="serialization")):
        wire = json.dumps(schema, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        assert hashlib.sha256(wire.encode()).hexdigest() == digest


@pytest.mark.parametrize(("version", "name"), list(_REPORTS))
def test_complete_report_output(version: int, name: str) -> None:
    expected = deepcopy(_REPORTS[version, name])
    raw = deepcopy(expected)
    parsed = DDoSAttackReport.model_validate(raw)
    assert raw == expected
    # Pydantic spells UTC as Z. Preserve every other value, array order and explicit null.
    for item in [expected["summary"], *expected["findings"]]:
        for field in ("first_seen", "last_seen"):
            if item[field] is not None:
                item[field] = item[field].replace("+00:00", "Z")
    actual = parsed.model_dump(mode="json", exclude_unset=True)
    assert json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)


def _reject(raw: object, message: str, loc: tuple[str, int] | tuple[()] = ()) -> None:
    with pytest.raises(ValidationError) as raised:
        DDoSAttackReport.model_validate(raw)
    (error,) = raised.value.errors()
    assert error["loc"] == loc
    assert error["type"] == "value_error"
    assert error["msg"] == f"Value error, {message}"
    assert "ctx" in error and type(error["ctx"]["error"]) is ValueError


def _finding_error(raw: dict[str, Any], message: str) -> None:
    _reject(raw, message, ("findings", 0))


def test_finding_first_error() -> None:
    # Add defects in reverse order. Each must outrank every defect already present.
    raw = deepcopy(_REPORTS[4, "tcp_syn_inbound"])
    finding = raw["findings"][0]
    metrics = finding["metrics"]
    raw["limitations"] = []
    finding["evidence_codes"].append("VOLUME_GATE_MET")
    _finding_error(raw, "DDoS finding code arrays must not contain duplicates")
    finding["uncertainty_codes"].append("BOTNET_ATTRIBUTION_UNCONFIRMED")
    _finding_error(raw, "DDoS v3 mandatory uncertainty missing")
    metrics["distinct_sources"] = 99
    _finding_error(raw, "DDoS axis evidence disagrees with finding metrics")
    finding["recommendation_codes"].reverse()
    _finding_error(raw, "DDoS finding recommendations are inconsistent")
    finding["objective"] = "BANDWIDTH_EXHAUSTION"
    _finding_error(raw, "DDoS finding objective is inconsistent")
    metrics["distinct_sources"] = 0
    _finding_error(raw, "DDoS distributed-source evidence is inconsistent")
    finding["severity"] = "CRITICAL"
    _finding_error(raw, "DDoS finding severity is inconsistent")
    finding["id"] = "ddos-0000000000000000"
    _finding_error(raw, "DDoS finding ID is inconsistent")
    metrics["response_ratio"] = 0.0
    _finding_error(raw, "DDoS TCP response uncertainty is inconsistent")
    metrics["syn_only_ratio"] = None
    _finding_error(raw, "DDoS TCP finding is missing required ratios")
    finding["likelihood"] = "LIKELY"
    _finding_error(raw, "likely DDoS finding has limiting uncertainty")
    metrics["baseline_ratio"] = 1.0
    _finding_error(raw, "DDoS baseline uncertainty is inconsistent")
    metrics["packet_count"] = None
    _finding_error(raw, "DDoS finding is missing required measured facts")
    finding["protocol"] = "UDP"
    _finding_error(raw, "DDoS finding protocol is inconsistent with attack type")
    finding["evidence_codes"] = []
    _finding_error(raw, "DDoS finding evidence gates are inconsistent")
    del metrics["packet_count"]
    _finding_error(raw, "DDoS finding measured facts do not match its attack type")
    finding["evidence_codes"] = ["UNKNOWN"]
    _finding_error(raw, "DDoS finding contains an unknown evidence code")
    finding["uncertainty_codes"].append("UNKNOWN")
    _finding_error(raw, "DDoS finding contains an unknown uncertainty code")
    finding["recommendation_codes"].append("UNKNOWN")
    _finding_error(raw, "DDoS finding contains an unknown recommendation code")
    finding["last_seen"] = "2026-09-14T23:59:59.999999Z"
    _finding_error(raw, "DDoS finding last_seen must not precede first_seen")
    metrics["packet_count"] = True
    _reject(raw, "DDoS count metrics must be JSON integers")


def test_multi_vector_first_error() -> None:
    raw = deepcopy(_REPORTS[4, "multi_vector"])
    finding = raw["findings"][0]
    finding["metrics"]["component_finding_count"] = 3
    _finding_error(raw, "DDoS component evidence disagrees")
    finding["confidence"] = "high"
    _finding_error(raw, "DDoS multi-vector confidence is inconsistent")
    finding["uncertainty_codes"].append("BASELINE_UNAVAILABLE")
    _finding_error(raw, "DDoS multi-vector uncertainty is inconsistent")
    finding["uncertainty_codes"] = []
    _finding_error(raw, "DDoS finding is missing mandatory family uncertainty")
    finding["metrics"]["component_types"] = []
    _finding_error(raw, "DDoS multi-vector components are inconsistent")


def test_reflection_first_error() -> None:
    raw = deepcopy(_REPORTS[4, "possible_reflection"])
    finding = raw["findings"][0]
    # Same observed sources and packet count, but no unmatched response samples.
    finding["classification"] = deepcopy(
        _REPORTS[4, "tcp_syn_inbound"]["findings"][0]["classification"]
    )
    _finding_error(raw, "DDoS reflection requires unmatched response samples")
    finding["likelihood"] = "LIKELY"
    _finding_error(raw, "DDoS reflection semantics are inconsistent")
    finding["metrics"]["average_packet_bytes"] = None
    _finding_error(raw, "DDoS UDP finding is missing required metrics")


def test_icmp_first_error() -> None:
    raw = deepcopy(_REPORTS[4, "icmp_echo"])
    metrics = raw["findings"][0]["metrics"]
    metrics["icmp_type_observed_packets"] = 0
    _finding_error(raw, "DDoS ICMP type uncertainty is inconsistent")
    metrics["icmp_echo_request_ratio"] = None
    _finding_error(raw, "DDoS ICMP finding is missing required metrics")


@pytest.mark.parametrize(
    ("name", "code"),
    [
        ("tcp_syn_inbound", "BOTNET_ATTRIBUTION_UNCONFIRMED"),
        ("tcp_syn_inbound", "SOURCE_SPOOFING_NOT_CONFIRMED"),
        ("multi_vector", "BOTNET_ATTRIBUTION_UNCONFIRMED"),
    ],
)
def test_legacy_classification_first_error(name: str, code: str) -> None:
    raw = deepcopy(_REPORTS[2, name])
    finding = raw["findings"][0]
    finding["evidence_codes"].append(finding["evidence_codes"][0])
    finding["uncertainty_codes"].append(code)
    _finding_error(raw, "DDoS finding classification uncertainty is inconsistent")
    finding["classification"]["confidence"] = "high"
    _finding_error(raw, "DDoS finding classification is inconsistent")


@pytest.mark.parametrize("scope", ["finding", "summary"])
def test_mixed_timezones_still_raise_type_error(scope: str) -> None:
    raw = deepcopy(_REPORTS[1, "tcp_syn_inbound"])
    item = raw["summary"] if scope == "summary" else raw["findings"][0]
    item["first_seen"] = "2026-09-15T00:00:00"
    raw["limitations"] = []
    with pytest.raises(TypeError, match="^can't compare offset-naive and offset-aware datetimes$"):
        DDoSAttackReport.model_validate(raw)


def test_report_first_error() -> None:
    raw = deepcopy(_REPORTS[2, "tcp_syn_inbound"])
    finding = raw["findings"][0]
    summary = raw["summary"]
    raw["limitations"].pop()
    _reject(raw, "DDoS report must preserve all mandatory limitations")
    raw["warnings"].append("BASELINE_UNAVAILABLE")
    _reject(raw, "DDoS report warnings must not contain duplicates")
    raw["warnings"].append("UNKNOWN")
    _reject(raw, "DDoS report contains an unknown warning code")
    raw["recommendations"].reverse()
    _reject(raw, "DDoS recommendation priorities must be contiguous")
    raw["recommendations"].pop()
    _reject(raw, "DDoS recommendation relationships are inconsistent")
    raw["confidence"] = "unknown"
    _reject(raw, "DDoS report confidence is inconsistent")
    finding["confidence"] = "high"
    _reject(raw, "DDoS finding confidence is inconsistent")
    raw["verdict"] = "attack_likely"
    _reject(raw, "DDoS report verdict is inconsistent")
    summary["first_seen"] = "2026-09-15T00:00:00.000001Z"
    _reject(raw, "DDoS finding times exceed the report summary")
    summary["byte_count"] = 0
    _reject(raw, "DDoS finding byte totals exceed the report summary")
    summary["packet_count"] = 0
    _reject(raw, "DDoS finding packet totals exceed the report summary")
    summary["target_count"] = 0
    _reject(raw, "DDoS finding targets exceed the report summary")
    summary["primary_objective"] = None
    _reject(raw, "DDoS primary summary is inconsistent")
    raw["primary_finding_id"] = None
    _reject(raw, "DDoS primary finding presence is inconsistent")
    raw["primary_finding_id"] = "absent"
    _reject(raw, "DDoS primary finding is not retained")
    raw["findings"].append(deepcopy(finding))
    summary.update(finding_count=2, displayed_finding_count=2)
    _reject(raw, "DDoS finding IDs must be unique")
    summary["truncated"] = True
    _reject(raw, "DDoS truncation flag is inconsistent")
    summary["coverage_complete"] = False
    _reject(raw, "DDoS complete coverage flag is inconsistent")
    summary["counts_are_lower_bounds"] = True
    _reject(raw, "DDoS lower-bound coverage flag is inconsistent")
    summary["displayed_finding_count"] = 1
    _reject(raw, "DDoS displayed finding count is inconsistent")
    summary["finding_count"] = 1
    _reject(raw, "DDoS finding counters are inconsistent")
    summary["scanned_records"] = 0
    _reject(raw, "DDoS scanned record count is inconsistent")
    del finding["metrics"]["hop_limit_min"]
    _reject(raw, "DDoS v2 finding is missing Phase 2 identity metrics")
    finding["common_patterns"] = []
    _reject(raw, "DDoS v2 finding requires patterns and signature candidates")
    del finding["common_patterns"]
    _reject(raw, "DDoS v2 finding is missing classification or patterns")
    raw["normal_reference"] = None
    _reject(raw, "DDoS report reference version mismatch")
    raw["catalog_version"] = "ddos-taxonomy-v1"
    _reject(raw, "DDoS report and taxonomy versions are inconsistent")
    summary["scanned_records"] = 0.0
    _reject(raw, "DDoS summary counters must be JSON integers")


def test_legacy_phase_field_presence() -> None:
    raw = deepcopy(_REPORTS[1, "tcp_syn_inbound"])
    raw["findings"][0]["classification"] = None
    _reject(raw, "DDoS v1 finding contains v2 classification fields")


def test_v4_signatures_share_context_and_follow_finding_order() -> None:
    raw = deepcopy(_REPORTS[4, "multi_vector"])
    first, second, _ = raw["findings"]
    second["signature_candidates"][0]["evaluation"]["attack"]["evidence_digest"] = "0" * 64
    _reject(raw, "DDoS global signature sample mismatch")
    first["common_patterns"] = []
    _reject(raw, "DDoS v2 finding requires patterns and signature candidates")
    raw["summary"]["packet_count"] = 0
    _reject(raw, "DDoS signature sample disagrees with report")
    del first["signature_candidates"][0]["evaluation"]
    _reject(raw, "DDoS signature version mismatch")
    raw["summary"]["coverage_complete"] = False
    _reject(raw, "DDoS axis coverage disagrees with report")
    first["classification"] = None
    _reject(raw, "DDoS classification version mismatch")
    del raw["normal_reference"]
    _reject(raw, "DDoS report reference version mismatch")


def test_missing_signature_context_precedes_phase_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    # A valid v4 constructor always supplies a context. Fault only that boundary.
    raw = deepcopy(_REPORTS[4, "tcp_syn_inbound"])
    raw["findings"][0]["common_patterns"] = []
    monkeypatch.setattr(schemas, "SignatureReportContext", lambda *_: None)
    _reject(raw, "DDoS signature context missing")


def test_likely_evidence_precedes_confidence() -> None:
    raw = deepcopy(_REPORTS[1, "tcp_syn_inbound"])
    finding = raw["findings"][0]
    finding.update(likelihood="LIKELY", severity="HIGH", uncertainty_codes=[])
    finding["metrics"].update(response_ratio=0.0, baseline_ratio=5.0, record_count=100)
    raw["verdict"] = "attack_likely"
    _reject(raw, "DDoS finding confidence is inconsistent")
    finding["metrics"]["record_count"] = 99
    _reject(raw, "likely DDoS finding has insufficient target-local evidence")
    raw["verdict"] = "suspicious_traffic"
    _reject(raw, "DDoS report verdict is inconsistent")
    raw["warnings"].append("SENSOR_CLOCK_SKEW")
    raw["summary"]["coverage_complete"] = False
    _reject(raw, "likely DDoS findings require complete sufficient evidence")


def test_final_finiteness_check_on_an_already_parsed_report() -> None:
    parsed = DDoSAttackReport.model_validate(deepcopy(_REPORTS[1, "tcp_syn_inbound"]))
    parsed.findings[0].metrics.peak_bits_per_second = float("nan")
    _reject(parsed, "DDoS report contains a non-finite number")
    parsed.limitations.clear()
    _reject(parsed, "DDoS report must preserve all mandatory limitations")
