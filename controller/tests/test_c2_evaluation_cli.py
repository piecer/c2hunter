"""The offline CLI must produce inspectable artifacts without external services."""

import hashlib
import importlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
from test_c2_evaluation_manifest import (
    encode,
    independent_clone,
    manifest_data,
    packet_manifest_data,
    refresh_digest,
)


@pytest.mark.parametrize("field", ["packet_count", "total_bytes"])
@pytest.mark.parametrize("value", [2**53 + 1, 10**400])
def test_cli_rejects_unsafe_counts_without_traceback(
    tmp_path: Path, field: str, value: int
) -> None:
    data = manifest_data()
    case = data["cases"][0]
    for row in case["job"]["flow_records"]:
        row[field] = value
    refresh_digest(case)
    manifest = tmp_path / "invalid.json"
    manifest.write_bytes(encode(data))
    output = tmp_path / "run"
    result = run_cli(manifest, output)
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == (
        "EVALUATION_REJECTED: invalid input or unavailable new output directory\n"
    )
    assert not output.exists()


@pytest.mark.parametrize("protocol", ["tcp", "Tcp", " TCP", "TCP "])
def test_cli_rejects_noncanonical_protocol_before_evaluation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    protocol: str,
) -> None:
    from c2hunter_controller import c2_evaluation_cli as module

    data = manifest_data()
    case = data["cases"][0]
    for row in case["job"]["flow_records"]:
        row["protocol"] = protocol
    refresh_digest(case)
    manifest = tmp_path / "invalid.json"
    manifest.write_bytes(encode(data))
    output = tmp_path / "run"

    def forbidden(*args, **kwargs):
        pytest.fail("invalid observation reached evaluation")

    monkeypatch.setattr(module, "evaluate_manifest", forbidden)
    assert (
        module.main(
            [
                "--arm-id",
                "rules-a",
                "--manifest",
                str(manifest),
                "--output",
                str(output),
                "--split",
                "VALIDATION",
                "--ai-limit",
                "1",
            ]
        )
        == 1
    )
    assert capsys.readouterr().err == (
        "EVALUATION_REJECTED: invalid input or unavailable new output directory\n"
    )
    assert not output.exists()


@pytest.mark.parametrize("split", ["VALIDATION", "CALIBRATION"])
def test_cli_rejects_default_equivalent_source(tmp_path: Path, split: str) -> None:
    data = manifest_data()
    case = data["cases"][0]
    case["job"]["flow_records"][0].pop("attack_target_ip", None)
    refresh_digest(case)
    other = independent_clone(case, split)
    other["job"]["flow_records"][0]["attack_target_ip"] = None
    refresh_digest(other)
    data["cases"].append(other)
    manifest = tmp_path / "invalid.json"
    manifest.write_bytes(encode(data))
    output = tmp_path / "run"
    result = run_cli(manifest, output)
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == (
        "EVALUATION_REJECTED: invalid input or unavailable new output directory\n"
    )
    assert not output.exists()


@pytest.mark.parametrize("sizes", [[-100, -100], [10**400], [65536]])
def test_cli_rejects_invalid_sizes(tmp_path: Path, sizes: list[int]) -> None:
    data = manifest_data()
    case = data["cases"][0]
    for row in case["job"]["flow_records"]:
        row["packet_sizes"] = sizes
    refresh_digest(case)
    manifest = tmp_path / "invalid.json"
    manifest.write_bytes(encode(data))
    output = tmp_path / "run"
    result = run_cli(manifest, output)
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == (
        "EVALUATION_REJECTED: invalid input or unavailable new output directory\n"
    )
    assert not output.exists()


@pytest.mark.parametrize("value", [2**53 + 1, 10**400])
def test_cli_rejects_packet_payload_without_traceback(tmp_path: Path, value: int) -> None:
    manifest = tmp_path / "invalid-packet.json"
    manifest.write_bytes(encode(packet_manifest_data(value)))
    output = tmp_path / "rejected"
    result = run_cli(manifest, output)
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == (
        "EVALUATION_REJECTED: invalid input or unavailable new output directory\n"
    )
    assert not output.exists()


def test_cli_packet_burst_control(tmp_path: Path) -> None:
    manifest = tmp_path / "packet.json"
    data = packet_manifest_data()
    assert len(data["cases"][0]["job"]["flow_records"]) == 36
    manifest.write_bytes(encode(data))
    output = tmp_path / "control"
    result = run_cli(manifest, output)
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    report = json.loads((output / "baseline.json").read_text())
    assert report["model_calls"] == 0
    assert report["runtime"] == data["experiment"]["runtime"]
    assert_valid_receipt(output)


@pytest.mark.parametrize("value", [10**400, -(10**400)])
def test_cli_rejects_detector_weight_overflow_without_traceback(tmp_path: Path, value: int) -> None:
    data = manifest_data()
    case = data["cases"][0]
    case["job"]["analysis"]["detector_weights"]["periodic_beacon"] = value
    refresh_digest(case)
    manifest = tmp_path / "invalid-weight.json"
    manifest.write_bytes(encode(data))
    output = tmp_path / "rejected"
    result = run_cli(manifest, output)
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == (
        "EVALUATION_REJECTED: invalid input or unavailable new output directory\n"
    )
    assert not output.exists()


def test_cli_subprocess_inherits_source_origins() -> None:
    names = [
        "c2hunter_controller.c2_evaluation_cli",
        "c2hunter_controller.c2_evaluation_manifest",
        "c2hunter_controller.c2_evaluation",
        "c2hunter_controller.c2_evaluation_matching",
        "c2hunter_analysis.c2_input",
    ]
    expected = {name: importlib.import_module(name).__file__ for name in names}
    child = subprocess.run(
        [
            sys.executable,
            "-c",
            "import importlib,json,sys; "
            "print(json.dumps({n:importlib.import_module(n).__file__ for n in sys.argv[1:]}))",
            *names,
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    assert json.loads(child.stdout) == expected
    root = Path(__file__).resolve().parents[2]
    for filename in expected.values():
        assert filename is not None
        assert Path(filename).is_relative_to(root)


def run_cli(manifest: Path, output: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "c2hunter_controller.c2_evaluation_cli",
            "--manifest",
            str(manifest),
            "--output",
            str(output),
            "--split",
            "VALIDATION",
            "--ai-limit",
            "1",
            "--arm-id",
            "rules-a",
            *extra,
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_cli_writes_bound_report_and_refuses_overwrite(tmp_path: Path) -> None:
    manifest = tmp_path / "manifest.json"
    manifest.write_bytes(encode(manifest_data()))
    output = tmp_path / "run"
    first = run_cli(manifest, output)
    assert first.returncode == 0, first.stderr
    report = json.loads((output / "baseline.json").read_text())
    assert report["provenance"] == "SYNTHETIC"
    assert report["runtime"]["sources"]
    assert report["runtime"]["python_version"]
    assert report["model_calls"] == 0
    assert report["operational_effectiveness_verified"] is False
    assert json.loads((output / "miss-ledger.json").read_text()) == report["miss_ledger"]
    assert "SYNTHETIC" in (output / "baseline.md").read_text()
    assert_valid_receipt(output)
    before = {path.name: path.read_bytes() for path in output.iterdir()}
    second = run_cli(manifest, output)
    assert second.returncode != 0
    assert {path.name: path.read_bytes() for path in output.iterdir()} == before


def test_cli_can_opt_in_local_publication(tmp_path: Path) -> None:
    manifest = tmp_path / "manifest.json"
    data = manifest_data()
    data["experiment"]["local_publication"] = True
    manifest.write_bytes(encode(data))
    output = tmp_path / "run"
    result = run_cli(manifest, output, "--local-publication")
    assert result.returncode == 0, result.stderr
    report = json.loads((output / "baseline.json").read_text())
    assert report["publication_status"] == "LOCAL_SQLITE_REPLAY"
    assert report["metrics"]["local_publication_episode_recall"]["value"] == 1.0
    assert "LOCAL_SQLITE_REPLAY" in (output / "baseline.md").read_text()
    assert_valid_receipt(output)


def test_cli_preserves_validated_runtime_and_checks_requested_arm(tmp_path: Path) -> None:
    manifest = tmp_path / "manifest.json"
    data = manifest_data()
    manifest.write_bytes(encode(data))
    output = tmp_path / "accepted"
    result = run_cli(manifest, output, "--arm-id", "rules-a")
    assert result.returncode == 0, result.stderr
    report = json.loads((output / "baseline.json").read_text())
    assert report["runtime"] == data["experiment"]["runtime"]
    assert report["runtime"] == report["runtime_binding"]["runtime"]
    assert report["comparison"]["comparison_equivalence"] == "NOT_ESTABLISHED"
    rejected = tmp_path / "rejected"
    mismatch = run_cli(manifest, rejected, "--arm-id", "other-arm")
    assert mismatch.returncode == 1
    assert not rejected.exists()


def assert_valid_receipt(output: Path) -> None:
    completion = json.loads((output / "complete.json").read_text())
    assert completion["schema_version"] == "c2-evaluation-complete-v1"
    assert set(completion["sha256"]) == {"baseline.json", "baseline.md", "miss-ledger.json"}
    for name, digest in completion["sha256"].items():
        assert hashlib.sha256((output / name).read_bytes()).hexdigest() == digest


def test_receipt_serialization_failure_never_creates_completion_marker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from c2hunter_controller import c2_evaluation_cli as module

    original = json.JSONEncoder.iterencode
    faults = []

    def fail_receipt(self, value, *args, **kwargs):
        if isinstance(value, dict) and value.get("schema_version") == "c2-evaluation-complete-v1":
            faults.append("receipt")
            yield "{"
            raise ValueError("SENSITIVE_TEST_SENTINEL")
        yield from original(self, value, *args, **kwargs)

    manifest = tmp_path / "manifest.json"
    manifest.write_bytes(encode(manifest_data()))
    output = tmp_path / "run"
    monkeypatch.setattr(json.JSONEncoder, "iterencode", fail_receipt)
    assert (
        module.main(
            [
                "--arm-id",
                "rules-a",
                "--manifest",
                str(manifest),
                "--output",
                str(output),
                "--split",
                "VALIDATION",
                "--ai-limit",
                "1",
            ]
        )
        == 1
    )
    assert faults == ["receipt"]
    assert not (output / "complete.json").exists()
    assert json.loads((output / "baseline.json").read_text())["schema_version"] == (
        "c2-evaluation-report-v1"
    )
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == (
        "EVALUATION_REJECTED: invalid input or unavailable new output directory\n"
    )


def test_cli_validation_error_does_not_echo_input_or_publish(tmp_path: Path) -> None:
    manifest = tmp_path / "invalid.json"
    value = manifest_data()
    value["private_value"] = "SENSITIVE_TEST_SENTINEL"
    manifest.write_bytes(encode(value))
    output = tmp_path / "run"
    result = run_cli(manifest, output)
    assert result.returncode != 0
    assert "SENSITIVE_TEST_SENTINEL" not in result.stderr + result.stdout
    assert not output.exists()
