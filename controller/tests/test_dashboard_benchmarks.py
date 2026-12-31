"""Exercise the offline pilots without inheriting any controller settings."""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _suite(name, expected, tmp_path):
    paths = ("controller/src", "analysis/src", "controller/tests", "tools/benchmark")
    run = subprocess.run(
        [sys.executable, "-B", str(ROOT / "tools/benchmark" / f"test_dashboard_{name}.py")],
        cwd=tmp_path,
        env={
            "HOME": str(tmp_path),
            "TMPDIR": str(tmp_path),
            "PYTHONPATH": os.pathsep.join(str(ROOT / path) for path in paths),
        },
        timeout=90,
        text=True,
        capture_output=True,
    )
    assert run.returncode == 0, run.stderr
    assert f"Ran {expected} tests" in run.stderr
    assert run.stderr.rstrip().endswith("OK")


def test_dashboard_shadow_comparisons(tmp_path):
    _suite("shadow", 10, tmp_path)


def test_dashboard_sqlite_contention_and_readback(tmp_path):
    _suite("contention", 3, tmp_path)
