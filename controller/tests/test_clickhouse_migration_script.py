"""Exercise the real migration shell with an owned, non-network Docker adapter.

These tests cover orchestration, not ClickHouse SQL/database acceptance. No real
Docker command or service is invoked, even if the host has running containers.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[2] / "scripts/migrate-clickhouse-flow-layout.sh"

DOCKER_ADAPTER = r"""
import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]
assert args[:3] == ["compose", "--env-file", "owned-test.env"], args
operation = args[3:]
query = sys.stdin.read() if operation[:3] == ["exec", "-T", "clickhouse"] else ""
with Path(os.environ["MIGRATION_TEST_LOG"]).open("a") as stream:
    stream.write(json.dumps({"operation": operation, "query": query}) + "\n")
scenario = os.environ["MIGRATION_TEST_SCENARIO"]
if operation == ["ps", "--status", "running", "--services"]:
    print("web" if scenario == "stopped" else "controller\nweb")
elif operation in (["stop", "controller"], ["start", "controller"]):
    pass
elif operation[:3] == ["exec", "-T", "clickhouse"]:
    if query.startswith("SELECT engine"):
        print("" if scenario == "missing" else "ReplacingMergeTree")
    elif query.startswith("SELECT available_space"):
        print("1" if scenario == "disk-full" else "1000000")
    elif query.startswith("SELECT coalesce(total_bytes"):
        print("1000")
    elif query.startswith("SELECT formatDateTime"):
        print("2026-01-01 00:00:00")
    elif query.startswith("SELECT count() FROM flow_records WHERE"):
        print("3")
    elif query.startswith("SELECT count() FROM flow_records_v2_"):
        print("2" if scenario == "row-mismatch" else "3")
    elif query.lstrip().startswith("INSERT INTO") and scenario == "copy-failure":
        sys.exit(17)
    elif not query.lstrip().startswith(("CREATE TABLE", "INSERT INTO", "RENAME TABLE")):
        raise AssertionError(query)
else:
    raise AssertionError(operation)
"""


@pytest.fixture
def run_migration(tmp_path):
    adapter = tmp_path / "docker"
    adapter.write_text(f"#!{sys.executable}\n" + DOCKER_ADAPTER)
    adapter.chmod(0o700)
    log = tmp_path / "calls.jsonl"

    def run(*, scenario="success", confirm="yes", **settings):
        env = {
            "PATH": f"{tmp_path}:/usr/bin:/bin",
            "HOME": str(tmp_path),
            "TMPDIR": str(tmp_path),
            "ENV_FILE": "owned-test.env",
            "MIGRATION_TEST_LOG": str(log),
            "MIGRATION_TEST_SCENARIO": scenario,
            "CONFIRM_CLICKHOUSE_FLOW_MIGRATION": confirm,
            **settings,
        }
        result = subprocess.run(
            ["/bin/bash", str(SCRIPT)],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return result, calls

    return run


@pytest.mark.parametrize(
    "setting", ["RETENTION_DAYS", "MIGRATION_MAX_THREADS", "MIGRATION_MAX_MEMORY_BYTES"]
)
@pytest.mark.parametrize("value", ["0", "00", "000", "-1", "1.5", "1; SELECT 1", "1\n"])
def test_invalid_settings_refuse_before_any_service_command(run_migration, setting, value):
    result, calls = run_migration(**{setting: value})
    assert result.returncode == 2
    assert "positive integers" in result.stderr
    assert calls == []


@pytest.mark.parametrize("confirmation", ["", "true", "YES"])
def test_confirmation_is_required_before_any_service_command(run_migration, confirmation):
    result, calls = run_migration(confirm=confirmation)
    assert result.returncode == 2
    assert "explicit confirmation" in result.stderr
    assert calls == []


@pytest.mark.parametrize("empty", [False, True])
def test_unset_and_empty_settings_use_existing_defaults(run_migration, empty):
    settings = (
        dict.fromkeys(("RETENTION_DAYS", "MIGRATION_MAX_THREADS", "MIGRATION_MAX_MEMORY_BYTES"), "")
        if empty
        else {}
    )
    result, calls = run_migration(**settings)
    assert result.returncode == 0, result.stderr
    queries = "\n".join(c["query"] for c in calls)
    assert "INTERVAL 30 DAY DELETE" in queries
    assert "max_threads=2, max_memory_usage=2147483648" in queries


def test_positive_decimal_settings_retain_leading_zero_compatibility(run_migration):
    result, calls = run_migration(
        RETENTION_DAYS="01", MIGRATION_MAX_THREADS="02", MIGRATION_MAX_MEMORY_BYTES="01000000"
    )
    assert result.returncode == 0, result.stderr
    queries = "\n".join(c["query"] for c in calls)
    assert "INTERVAL 01 DAY DELETE" in queries
    assert "max_threads=02, max_memory_usage=01000000" in queries


@pytest.mark.parametrize("scenario", ["success", "stopped"])
def test_success_preserves_source_backup_and_prior_controller_state(run_migration, scenario):
    result, calls = run_migration(
        scenario=scenario,
        RETENTION_DAYS="45",
        MIGRATION_MAX_THREADS="3",
        MIGRATION_MAX_MEMORY_BYTES="536870912",
    )
    assert result.returncode == 0, result.stderr
    assert "Rows copied: 3" in result.stdout
    queries = [call["query"] for call in calls if call["query"]]
    assert len([q for q in queries if q.startswith("RENAME TABLE")]) == 1
    rename = queries[-1]
    assert rename.startswith("RENAME TABLE flow_records TO flow_records_legacy_")
    assert ", flow_records_v2_" in rename and rename.rstrip().endswith(" TO flow_records")
    assert not any("DROP TABLE" in query for query in queries)
    assert "INTERVAL 45 DAY DELETE" in "\n".join(queries)
    assert "max_threads=3, max_memory_usage=536870912" in "\n".join(queries)
    lifecycle = [c["operation"] for c in calls if c["operation"][0] in ("stop", "start")]
    expected = [] if scenario == "stopped" else [["stop", "controller"], ["start", "controller"]]
    assert lifecycle == expected
    if scenario == "success":
        assert calls[-1]["operation"] == ["start", "controller"]


@pytest.mark.parametrize(
    ("scenario", "expected_exit"),
    [("missing", 1), ("disk-full", 1), ("copy-failure", 17), ("row-mismatch", 1)],
)
def test_failure_never_publishes_or_deletes_and_restores_controller(
    run_migration, scenario, expected_exit
):
    result, calls = run_migration(scenario=scenario)
    assert result.returncode == expected_exit
    assert "migration completed" not in result.stdout
    assert calls[-1]["operation"] == ["start", "controller"]
    queries = "\n".join(c["query"] for c in calls)
    assert "RENAME TABLE" not in queries
    assert "DROP TABLE" not in queries
    if scenario in ("missing", "disk-full"):
        assert "CREATE TABLE" not in queries
