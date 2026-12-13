"""Validate and summarize the same DDoS report in both publication paths."""

from __future__ import annotations

from typing import Any

from .schemas import DDoSAttackReport


def _validated_ddos_report(value: object, job: dict[str, Any] | None = None) -> dict[str, Any]:
    report = DDoSAttackReport.model_validate(value)
    result = report.model_dump(mode="json", exclude_unset=True)
    if job is not None:
        from c2hunter_analysis.ddos_signatures import load_reference

        snapshot = load_reference(job)
        expected = snapshot["reference"] if snapshot is not None else None
        if expected is not None and report.version != "ddos-attack-report-v4":
            raise ValueError("selected reference requires an evaluated report")
        if report.version == "ddos-attack-report-v4" and result["normal_reference"] != expected:
            raise ValueError("report reference disagrees with admitted snapshot")
        for finding in result["findings"]:
            for candidate in finding.get("signature_candidates", []):
                actual = candidate.get("evaluation", {}).get("normal", {}).get("reference")
                if actual != expected:
                    raise ValueError("report reference disagrees with admitted snapshot")
    return result


def _ddos_summary(report: dict[str, Any]) -> dict[str, Any]:
    summary = report["summary"]
    return {
        "verdict": report["verdict"],
        "confidence": report["confidence"],
        "finding_count": summary["finding_count"],
        "primary_attack_type": summary["primary_attack_type"],
        "primary_objective": summary["primary_objective"],
        "coverage_complete": summary["coverage_complete"],
    }
