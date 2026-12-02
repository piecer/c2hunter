"""Run the real CI audit shell: scanner failures must not become package exemptions."""

from __future__ import annotations

import json
import os
import re
import subprocess
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(
    ("report", "exit_code"),
    [
        ({"vulnerabilities": {}}, 0),
        ({"vulnerabilities": {"react-router": {"severity": "high", "via": []}}}, 1),
        ({"vulnerabilities": {"react-router-dom": {"severity": "high", "via": []}}}, 1),
        ({"vulnerabilities": {"other-package": {"severity": "high", "via": []}}}, 1),
        ({"error": {"code": "SYNTHETIC_SERVICE_FAILURE"}}, 7),
        ({}, 7),
    ],
)
def test_ci_audit_propagates_scanner_failure_without_package_exemption(
    tmp_path: Path,
    report: dict[str, object],
    exit_code: int,
) -> None:
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    step = re.search(r"^      - name: npm audit[^\n]*\n(.*?)(?=^      - )", workflow, re.M | re.S)
    assert step is not None
    body = step.group(1).split("        run: |\n", 1)[1]
    script = textwrap.dedent(body)
    executable = tmp_path / "bin" / "npm"
    executable.parent.mkdir()
    executable.write_text(
        "#!/usr/bin/python3\n"
        "import os, sys\n"
        "assert sys.argv[1] == 'audit'\n"
        "assert '--omit=dev' in sys.argv\n"
        "print(os.environ['AUDIT_REPORT'])\n"
        "raise SystemExit(int(os.environ['AUDIT_EXIT']))\n"
    )
    executable.chmod(0o700)
    (tmp_path / "web").mkdir()
    result = subprocess.run(
        ["bash", "-e", "-c", script],
        cwd=tmp_path,
        env={
            "PATH": str(executable.parent) + os.pathsep + "/usr/bin:/bin",
            "HOME": str(tmp_path),
            "TMPDIR": str(tmp_path),
            "AUDIT_REPORT": json.dumps(report),
            "AUDIT_EXIT": str(exit_code),
        },
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == exit_code, result.stdout + result.stderr


def test_patched_router_does_not_keep_a_stale_trivy_exception() -> None:
    active = {
        line.strip()
        for line in (ROOT / ".trivyignore").read_text().splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    assert "GHSA-qwww-vcr4-c8h2" not in active


@pytest.mark.parametrize("severity", ["info", "low", "moderate", "high", "critical"])
@pytest.mark.parametrize("package", ["react-router", "unrelated-package"])
def test_ci_audit_keeps_all_severities_blocking(
    tmp_path: Path, severity: str, package: str
) -> None:
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    step = re.search(r"^      - name: npm audit[^\n]*\n(.*?)(?=^      - )", workflow, re.M | re.S)
    assert step is not None
    script = textwrap.dedent(step.group(1).split("        run: |\n", 1)[1])
    executable = tmp_path / "bin" / "npm"
    executable.parent.mkdir()
    executable.write_text(
        "#!/usr/bin/python3\n"
        "import json, os, sys\n"
        "levels = ['info', 'low', 'moderate', 'high', 'critical', 'none']\n"
        "threshold = next((a.split('=', 1)[1] for a in sys.argv "
        "if a.startswith('--audit-level=')), 'low')\n"
        "severity = os.environ['AUDIT_SEVERITY']\n"
        "print(json.dumps({'vulnerabilities': {os.environ['AUDIT_PACKAGE']: "
        "{'severity': severity, 'via': []}}}))\n"
        "raise SystemExit(int(levels.index(severity) >= levels.index(threshold)))\n"
    )
    executable.chmod(0o700)
    (tmp_path / "web").mkdir()
    result = subprocess.run(
        ["bash", "-e", "-c", script],
        cwd=tmp_path,
        env={
            "PATH": str(executable.parent) + os.pathsep + "/usr/bin:/bin",
            "HOME": str(tmp_path),
            "TMPDIR": str(tmp_path),
            "AUDIT_SEVERITY": severity,
            "AUDIT_PACKAGE": package,
        },
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 1, result.stdout + result.stderr
