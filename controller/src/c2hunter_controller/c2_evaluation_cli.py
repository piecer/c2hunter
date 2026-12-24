"""Bounded local report entrypoint; no operational jobs or external AI/TI calls."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from .c2_evaluation import evaluate_manifest
from .c2_evaluation_manifest import MAX_MANIFEST_BYTES, load_manifest


def _coverage(effects: dict[str, Any]) -> list[str]:
    rule = effects["RULE"]
    if rule is None:
        return ["No measured cases; review effects unavailable."]
    count = effects["eligible_benign_episodes"]
    return [
        f"RULE: {rule['CONFIRMED_C2']['selected']} C2, "
        f"{rule['CONFIRMED_BENIGN']['selected']} benign, {rule['UNKNOWN']['selected']} unknown; "
        f"{rule['unassigned_selected']} unassigned IPs",
        f"Measured benign episodes: {count} (eligible and attributed)"
        if count
        else "No measured benign controls; zero counts are not a false-positive rate.",
    ]


def _comparison_lines(metrics: dict[str, Any], experiment: dict[str, Any]) -> list[str]:
    lines = [
        "",
        "## Attribution changes (same production selections)",
        "",
        "Label | Previous | Current | Gained | Lost",
        "--- | ---: | ---: | ---: | ---:",
    ]
    for label, row in metrics["matcher_delta"].items():
        lines.append(
            f"{label} | {row['previous']} | {row['current']} | {row['gained']} | {row['lost']}"
        )
    effects = metrics["review_effect"]
    lines.extend(
        [
            "",
            "## Fixed-budget review (simulated, relative to RULE)",
            "",
            f"Candidate limit: {experiment['max_candidates']}; "
            f"review limit: {experiment['ai_limit']}",
            f"Measured cases: {effects['measured_cases']}; excluded: {effects['excluded_cases']}",
            *_coverage(effects),
            "",
            "Order | C2 gained | C2 lost | Benign gained | Benign lost | Unknown | Unassigned IPs",
            "--- | ---: | ---: | ---: | ---: | ---: | ---:",
        ]
    )
    for name in ("CONTEXT", "DIVERSE"):
        effect = effects[name]
        if effect is None:
            continue
        c2, benign = effect["CONFIRMED_C2"], effect["CONFIRMED_BENIGN"]
        lines.append(
            f"{name} | {c2['gained']} | {c2['lost']} | {benign['gained']} | {benign['lost']} | "
            f"{effect['UNKNOWN']['selected']} | {effect['unassigned_selected']}"
        )
    return lines


def report_markdown(report: dict[str, Any]) -> str:
    # Do not interpolate arbitrary descriptions, oracle references or packet fields.
    lines = [
        "# C2 offline evaluation",
        f"Provenance: {report['provenance']}",
        f"Split: {report['split']}",
        "Operational effectiveness verified: false",
        "Model calls: 0; live capture/publication: not executed",
        f"Local publication: {report['publication_status']}",
        "",
        "## Episode metrics",
    ]
    metrics = dict(report["metrics"])
    comparison = _comparison_lines(metrics, report["experiment"])
    metrics.pop("matcher_delta")
    metrics.pop("review_effect")
    for name, metric in metrics.items():
        lines.append(f"- {name}: {json.dumps(metric, allow_nan=False)}")
    lines.extend(comparison)
    lines.extend(["", "## Limitations", *[f"- {item}" for item in report["limitations"]]])
    return "\n".join(lines) + "\n"


def write_report(output: Path, report: dict[str, Any]) -> None:
    contents = {
        "baseline.json": json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n",
        "baseline.md": report_markdown(report),
        "miss-ledger.json": json.dumps(report["miss_ledger"], indent=2, allow_nan=False) + "\n",
    }
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    hashes = {}
    for name, content in contents.items():
        data = content.encode()
        with (output / name).open("xb") as stream:
            stream.write(data)
        hashes[name] = hashlib.sha256(data).hexdigest()
    # Serialization must finish before the marker exists. Consumers must still
    # validate the complete receipt and hashes, not merely the filename's presence.
    receipt = (
        json.dumps(
            {"schema_version": "c2-evaluation-complete-v1", "sha256": hashes}, allow_nan=False
        )
        + "\n"
    ).encode()
    with (output / "complete.json").open("xb") as stream:
        stream.write(receipt)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument(
        "--output", type=Path, required=True, help="New directory; never overwritten"
    )
    parser.add_argument(
        "--split", choices=("DEVELOPMENT", "CALIBRATION", "VALIDATION"), required=True
    )
    parser.add_argument("--ai-limit", type=int, choices=range(1, 6), required=True)
    parser.add_argument("--arm-id", required=True, help="Must equal the predeclared arm identity")
    parser.add_argument(
        "--local-publication", action="store_true", help="Replay into invocation-owned SQLite only"
    )
    args = parser.parse_args(argv)
    try:
        if args.output.exists() or args.output.is_symlink():
            raise ValueError("output already exists")
        with args.manifest.open("rb") as stream:
            data = stream.read(MAX_MANIFEST_BYTES + 1)
        manifest = load_manifest(data)
        report = evaluate_manifest(
            manifest,
            split=args.split,
            ai_limit=args.ai_limit,
            local_publication=args.local_publication,
            arm_id=args.arm_id,
        )
        report["input_bytes_sha256"] = hashlib.sha256(data).hexdigest()
        write_report(args.output, report)
    except (OSError, ValueError):
        # Pydantic and filesystem exception text can echo sensitive input/path values.
        print(
            "EVALUATION_REJECTED: invalid input or unavailable new output directory",
            file=sys.stderr,
        )
        return 1
    print("EVALUATION_COMPLETE: offline artifacts written; effectiveness remains unverified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
