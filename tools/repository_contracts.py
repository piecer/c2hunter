"""Run the mandatory repository matrix against an explicitly owned PostgreSQL."""

import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from itertools import product
from pathlib import Path

import psycopg
from psycopg.conninfo import conninfo_to_dict

DSN = "C2H_TEST_OWNED_POSTGRES_DSN"
ROOT = Path(__file__).resolve().parents[1]


def parametrized(name, *axes):
    return {f"{name}[{'-'.join(values)}]" for values in product(*axes)}


# Required pytest identities, independent of the suites' current parametrization.
# Collect entire files so additions must also pass the native connection check.
RESULT_READERS = (
    "get_candidates",
    "get_candidate",
    "query_candidates",
    "query_candidate_page",
    "query_candidate_refs",
    "list_candidate_sets",
)
HISTORY = ("decision", "action", "ti_lookup", "misp_action")
WORKFLOW_READERS = (
    *(f"list_candidate_{kind}s" for kind in HISTORY),
    "list_candidate_workflow_records",
    "candidate_workflow_counts",
)
FINISHES = ("commit", "rollback")
WRITERS = ("update", "delete", "claim")
NATIVE = {
    "tests/test_candidate_result_postgres.py": {
        *parametrized(
            "test_postgres_facade_delegates_result_body",
            ("save_candidates", *RESULT_READERS, "_candidate_query_parts"),
        ),
        "test_postgres_result_values_replacement_groups_and_indexed_filters",
        *parametrized(
            "test_postgres_native_reader_transaction_ownership",
            ("success", "native-error"),
            ("owned", "borrowed"),
            RESULT_READERS,
        ),
        *parametrized(
            "test_postgres_native_late_save_failure_is_atomic",
            ("serialize", "insert", "audit-json", "audit-sql", "commit"),
        ),
        "test_postgres_capture_clock_json_and_copy_call_time_seams",
        *parametrized(
            "test_postgres_query_parts_and_sort_fail_before_cursor",
            ("query_candidate_page", "query_candidate_refs"),
        ),
        *parametrized(
            "test_postgres_native_json_text_materializes_inside_shared_cursor",
            set(RESULT_READERS) - {"query_candidate_refs"},
        ),
        "test_postgres_nullable_timestamp_and_missing_score_are_not_memory_or_sqlite",
        *parametrized(
            "test_postgres_native_save_fences_same_facade_readers",
            FINISHES,
            RESULT_READERS,
        ),
        *parametrized(
            "test_postgres_native_parent_delete_fences_result_save", FINISHES
        ),
    },
    "tests/test_candidate_workflow_postgres.py": {
        *parametrized(
            "test_real_postgres_explicit_writer_captures_connection_before_facade_lock",
            WRITERS,
        ),
        "test_real_postgres_patch_precedence_missing_values_and_detachment",
        *parametrized(
            "test_real_postgres_history_copies_id_order_and_late_list_lookup",
            (
                "save_candidate_decision-list_candidate_decisions-created_at",
                "save_candidate_action-list_candidate_actions-created_at",
                "save_candidate_ti_lookup-list_candidate_ti_lookups-fetched_at",
                "save_candidate_misp_action-list_candidate_misp_actions-created_at",
            ),
        ),
        *parametrized(
            "test_real_postgres_nested_put_audit_borrows_without_finishing",
            (f"save_candidate_{kind}" for kind in HISTORY),
        ),
        *parametrized(
            "test_real_postgres_workflow_reads_preserve_caller_transaction",
            WORKFLOW_READERS,
        ),
        *parametrized(
            "test_real_postgres_borrowed_read_failure_does_not_finish_owner",
            ("native-query", "python-materialization"),
        ),
        "test_real_postgres_owned_read_failure_rolls_back",
        "test_real_postgres_empty_history_selection_does_not_acquire_or_finish",
        "test_real_postgres_deferred_commit_failure_rolls_back_before_reuse",
        *parametrized(
            "test_real_postgres_trigger_failure_is_atomic_and_reusable",
            (*WRITERS, "audit"),
        ),
        *parametrized(
            "test_real_postgres_late_json_failure_preserves_identity_and_durable_state",
            ("update", "claim", "audit"),
        ),
        *parametrized(
            "test_real_postgres_update_return_copy_remains_after_commit",
            ("False", "True"),
        ),
        "test_real_postgres_aggregate_keeps_sql_validation_and_call_time_query_seam",
        "test_real_postgres_parent_lock_helper_is_late_bound_and_noncommitting",
        "test_real_postgres_competing_claims_have_one_winner_after_engine_wait",
        *parametrized(
            "test_postgres_facade_uses_extracted_workflow_body",
            (
                "update_candidate",
                "delete_candidate",
                "claim_candidate_misp_action",
                *WORKFLOW_READERS,
            ),
        ),
    },
    "tests/test_detector_preset_postgres.py": {
        *parametrized(
            "test_real_postgres_audit_trigger_rolls_back_objects_and_reuses",
            ("save", "update"),
        ),
        *parametrized(
            "test_real_postgres_audit_borrows_transaction_and_owner_commits_once",
            ("save", "update"),
        ),
        *parametrized(
            "test_real_postgres_missing_presets_commit_without_changing_default",
            ("update", "set-default", "delete"),
        ),
        *parametrized(
            "test_real_postgres_two_repositories_serialize_default_switches",
            ("save", "update", "set-default"),
        ),
    },
}
STATIC = {
    "tests/test_candidate_result_postgres.py::test_postgres_result_signature_and_static_contract",
    "tests/test_candidate_workflow_postgres.py::test_postgres_signatures_match_retained_protocol",
}
PUBLICATION = (
    "tests/test_result_publication.py::"
    "test_first_success_preserves_parts_and_duplicate_keeps_analyst_edit"
)
CONTRACTS = "tests/test_repository_contracts.py"
SHARED_CASES = (
    PUBLICATION,
    f"{CONTRACTS}::test_page_and_dashboard_read_boundaries",
    f"{CONTRACTS}::test_dashboard_projection_contract",
    f"{CONTRACTS}::test_history_page_and_compact_report_contract",
    f"{CONTRACTS}::test_signature_round_trip",
    f"{CONTRACTS}::test_signature_delete_http",
    f"{CONTRACTS}::test_sensor_replacement_and_group_isolation",
    f"{CONTRACTS}::test_integration_settings_conflict_and_reuse",
    f"{CONTRACTS}::test_flow_label_order_and_reassignment",
    f"{CONTRACTS}::test_allowlist_replacement_and_delete",
    f"{CONTRACTS}::test_ai_run_replay_and_terminal_winner",
    f"{CONTRACTS}::test_ai_descendant_duplicate_policies",
    f"{CONTRACTS}::test_historical_ai_admission_replays_snapshot",
    f"{CONTRACTS}::test_explicit_audit_appends_detached_events",
)
ADAPTERS = {
    f"{case}[{backend}]": backend
    for case in SHARED_CASES
    for backend in ("memory", "sqlite", "postgres")
}
SQLITE_OWNERSHIP = {
    "test_sqlite_delete_rollback_and_reuse",
    *parametrized(
        "test_sqlite_delete_borrows_an_active_transaction", ("False", "True")
    ),
    *parametrized(
        "test_sqlite_signature_delete_after_failed_patch",
        ("update-abort", "commit-busy"),
    ),
    *parametrized(
        "test_sqlite_signature_save_borrows_an_active_transaction", ("False", "True")
    ),
}
REQUIRED = (
    STATIC
    | ADAPTERS.keys()
    | {f"{CONTRACTS}::{case}" for case in SQLITE_OWNERSHIP}
    | {f"{suite}::{case}" for suite, cases in NATIVE.items() for case in cases}
)


def local_dsn(dsn):
    try:
        config = conninfo_to_dict(dsn)
    except psycopg.Error:
        return False
    if {"passfile", "service", "hostaddr"} & config.keys() or not config.get("dbname"):
        return False
    host = str(config.get("host", ""))
    port = str(config.get("port", ""))
    if "," in host or (port and not port.isdecimal()):
        return False
    return host.startswith("/") or (host in {"127.0.0.1", "::1"} and bool(port))


def verify_connection(connection, prefix):
    if type(connection) is not psycopg.Connection or connection.closed:
        raise RuntimeError("missing live psycopg connection")
    config = conninfo_to_dict(os.environ[DSN])
    info = connection.info
    for key in ("host", "port", "dbname", "user"):
        if key in config and str(getattr(info, key)) != config[key]:
            raise RuntimeError("unexpected PostgreSQL endpoint")
    # End our read before the test exercises transaction ownership.
    with connection.transaction():
        row = connection.execute("SELECT current_schema(), pg_backend_pid()").fetchone()
    if row is None:
        raise RuntimeError("missing PostgreSQL identity")
    schema, pid = row
    if pid != info.backend_pid or not re.fullmatch(prefix + "_[0-9a-f]{32}", schema):
        raise RuntimeError("expected isolated PostgreSQL schema")
    return schema, pid


def verify_stored(item):
    from c2hunter_controller.production import PostgresRepository

    repository, observed, control, _ = item.funcargs["stored"]
    if type(repository) is not PostgresRepository:
        raise RuntimeError("wrong adapter for native PostgreSQL contract")
    # Check the installed wrapper and live driver before the lazy property can
    # reconnect. Probe the driver directly, not the test's transaction observer.
    if (
        type(observed) is not item.module.ObservedConnection
        or repository._connection is not observed
    ):
        raise RuntimeError("unexpected PostgreSQL observer")
    if control is not item.funcargs["database"][1] or observed.native is control:
        raise RuntimeError("expected independent PostgreSQL control")
    schema, pid = verify_connection(observed.native, "lifecycle")
    if repository.connection is not observed:
        raise RuntimeError("detached PostgreSQL observer")
    control_schema, control_pid = verify_connection(control, "lifecycle")
    if schema != control_schema or pid == control_pid:
        raise RuntimeError("expected distinct PostgreSQL sessions in one schema")


def verify_backend(item):
    if item.nodeid.split("::", 1)[0] in NATIVE:
        verify_stored(item)
        return

    from c2hunter_controller.production import PostgresRepository
    from c2hunter_controller.repositories import MemoryRepository, SQLiteRepository

    types = {
        "memory": MemoryRepository,
        "sqlite": SQLiteRepository,
        "postgres": PostgresRepository,
    }
    backend = ADAPTERS[item.nodeid]
    adapter = item.funcargs["adapter"]
    if type(adapter) is not types[backend]:
        raise RuntimeError("wrong adapter for repository contract")
    if backend == "postgres":
        verify_connection(adapter.connection, "publication")


class ContractReports:
    """Reconcile collection before filtering, observed backends and all phases."""

    def __init__(self):
        self.collected = []
        self.checked = Counter()
        self.passed = Counter()
        self.invalid = False
        self.failure = ""

    def pytest_itemcollected(self, item):
        self.collected.append(item.nodeid)

    def pytest_deselected(self, items):
        self.invalid |= bool(items)

    def pytest_runtest_call(self, item):
        suite = item.nodeid.split("::", 1)[0]
        if item.nodeid in ADAPTERS or (suite in NATIVE and item.nodeid not in STATIC):
            verify_backend(item)
        self.checked[item.nodeid] += 1

    def pytest_runtest_logreport(self, report):
        if not report.passed or hasattr(report, "wasxfail"):
            self.invalid = True
            self.failure = self.failure or report.nodeid
        self.passed[report.nodeid, report.when] += 1

    def complete(self):
        nodes = set(self.collected)
        if self.invalid or len(nodes) != len(self.collected):
            return False
        if not REQUIRED <= nodes:
            return False
        expected = Counter(
            (node, phase) for node in nodes for phase in ("setup", "call", "teardown")
        )
        return self.checked == Counter(nodes) and self.passed == expected

    def pytest_sessionfinish(self, session, exitstatus):
        fixture = Path(os.environ["H2H3_PG_FIXTURE"])
        if exitstatus == 0 and self.complete():
            with fixture.with_name("passed").open("x") as receipt:
                receipt.write(str(len(self.collected)))
        elif self.failure:
            case = self.failure
            if case not in ADAPTERS:
                case = case.split("::", 1)[0]
            if case in ADAPTERS or case in NATIVE or case == CONTRACTS:
                fixture.with_name("failure").write_text(case)


def pytest_configure(config):
    config.pluginmanager.register(ContractReports())


def require_success(directory, code):
    receipt = directory / "passed"
    minimum = len(REQUIRED)
    if code == 0 and receipt.is_file() and not receipt.is_symlink():
        count = receipt.read_text()
        if re.fullmatch("[1-9][0-9]{0,6}", count) and int(count) >= minimum:
            return int(count)
    failure = directory / "failure"
    case = failure.read_text() if failure.is_file() else ""
    if case not in ADAPTERS and case not in NATIVE and case != CONTRACTS:
        case = "collection or execution incomplete"
    sys.exit(f"Repository contracts rejected (pytest exit {code}): {case}")


def run_matrix(directory, dsn):
    with tempfile.NamedTemporaryFile("w", dir=directory, delete=False) as fixture:
        json.dump({"dsn": dsn}, fixture)
    command = [
        sys.executable,
        "-B",
        "-s",
        "-m",
        "pytest",
        "-p",
        "tools.repository_contracts",
        "-p",
        "no:cacheprovider",
        "--rootdir=controller",
        "-x",
        *("controller/" + target for target in (*NATIVE, PUBLICATION, CONTRACTS)),
    ]
    # Pytest diagnostics (including fixture errors) can contain raw DSNs. Do not
    # publish them or inherit user PG defaults, application settings or plugins.
    result = subprocess.run(  # noqa: S603 -- fixed interpreter and test selection, no shell.
        command,
        cwd=ROOT,
        env={
            "HOME": str(directory),
            "TMPDIR": str(directory),
            "PATH": os.defpath,
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
            "PGCONNECT_TIMEOUT": "5",
            "PGPASSFILE": str(directory / "no-passfile"),
            DSN: dsn,
            "H2H3_PG_FIXTURE": fixture.name,
        },
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return require_success(directory, result.returncode)


def main():
    if os.environ.get("PYTEST_ADDOPTS"):
        sys.exit("Unset PYTEST_ADDOPTS; the repository matrix has a fixed selection")
    dsn = os.environ.get(DSN, "")
    if not local_dsn(dsn):
        sys.exit(f"{DSN} must explicitly target a disposable local PostgreSQL database")
    with tempfile.TemporaryDirectory(prefix="repository-contracts-") as directory:
        passed = run_matrix(Path(directory), dsn)
    for node in ADAPTERS:
        print(f"PASSED {node}")
    print(f"Repository contracts: {passed} passed; no skips or deselections")


if __name__ == "__main__":
    main()
