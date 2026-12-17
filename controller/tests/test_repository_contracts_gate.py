"""Exercise the dedicated launcher offline; these controls never provision a database."""

import importlib
import os
import subprocess
import sys
import textwrap
from collections import defaultdict
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = Path("tools/repository_contracts.py")
DSN = "C2H_TEST_OWNED_POSTGRES_DSN"
CANARY = "unpublished-fixture-canary"
NATIVE_SUITES = ("candidate_result", "candidate_workflow", "detector_preset")
PUBLICATION_CASE = "test_first_success_preserves_parts_and_duplicate_keeps_analyst_edit"
SHARED_CASES = (
    "test_page_and_dashboard_read_boundaries",
    "test_dashboard_projection_contract",
    "test_history_page_and_compact_report_contract",
    "test_signature_round_trip",
    "test_signature_delete_http",
    "test_sensor_replacement_and_group_isolation",
    "test_integration_settings_conflict_and_reuse",
    "test_flow_label_order_and_reassignment",
    "test_allowlist_replacement_and_delete",
    "test_ai_run_replay_and_terminal_winner",
    "test_ai_descendant_duplicate_policies",
    "test_historical_ai_admission_replays_snapshot",
    "test_explicit_audit_appends_detached_events",
)


def run_gate(root, **env):
    assert (root / SCRIPT).is_file(), "missing dedicated repository-contracts launcher"
    return subprocess.run(
        [sys.executable, "-B", str(root / SCRIPT)],
        cwd=root,
        env={"HOME": str(root), "TMPDIR": str(root), "PATH": os.defpath, **env},
        capture_output=True,
        text=True,
        timeout=30,
    )


@pytest.mark.parametrize(
    "dsn",
    [
        "",
        "   ",
        "service=unowned",
        "dbname=default",
        "host=nonlocal.invalid dbname=foreign",
        "host=/private,/another dbname=foreign",
        "host=/private hostaddr=192.0.2.1 dbname=foreign",
        "host=/private dbname=foreign passfile=/borrowed",
    ],
)
def test_no_default_remote_or_indirect_database(tmp_path, dsn):
    assert (ROOT / SCRIPT).is_file(), "missing dedicated repository-contracts launcher"
    (tmp_path / "tools").mkdir()
    (tmp_path / SCRIPT).write_bytes((ROOT / SCRIPT).read_bytes())
    borrowed = tmp_path / "borrowed"
    borrowed.write_text(CANARY)
    result = run_gate(
        tmp_path,
        **{DSN: dsn, "H2H3_PG_FIXTURE": str(borrowed), "PGPASSWORD": CANARY},
    )
    assert result.returncode != 0
    assert DSN in result.stderr and CANARY not in result.stdout + result.stderr
    assert borrowed.read_text() == CANARY


@pytest.mark.parametrize("name", [*SHARED_CASES, PUBLICATION_CASE])
def test_claimed_postgres_cell_rejects_wrong_adapter_or_connection_double(monkeypatch, name):
    from c2hunter_controller.production import PostgresRepository
    from c2hunter_controller.repositories import MemoryRepository

    monkeypatch.syspath_prepend(str(ROOT))
    gate = importlib.import_module("tools.repository_contracts")

    suite = "tests/test_result_publication.py" if name == PUBLICATION_CASE else gate.CONTRACTS
    item = SimpleNamespace(nodeid=f"{suite}::{name}[postgres]", funcargs={})
    item.funcargs["adapter"] = MemoryRepository()
    with pytest.raises(RuntimeError, match="wrong adapter"):
        gate.verify_backend(item)
    monkeypatch.setattr(PostgresRepository, "connection", object())
    item.funcargs["adapter"] = object.__new__(PostgresRepository)
    with pytest.raises(RuntimeError, match="live psycopg"):
        gate.verify_backend(item)


class IdentityProbe:
    """Synthetic driver boundary; no connections or PG fixtures are opened."""

    def __init__(self, pid):
        self.info = SimpleNamespace(backend_pid=pid)
        self.schema = "lifecycle_" + "a" * 32
        self.closed = False
        self.events = []

    @contextmanager
    def transaction(self):
        self.events.append("enter")
        try:
            yield
        finally:
            self.events.append("exit")

    def execute(self, query):
        self.events.append(query)
        return SimpleNamespace(fetchone=lambda: (self.schema, self.info.backend_pid))


@pytest.fixture(params=NATIVE_SUITES)
def native_item(monkeypatch, request):
    monkeypatch.syspath_prepend(str(ROOT))
    gate = importlib.import_module("tools.repository_contracts")
    module = importlib.import_module(f"tests.test_{request.param}_postgres")
    monkeypatch.setattr(gate.psycopg, "connect", lambda *a, **k: pytest.fail("unexpected connect"))
    monkeypatch.setattr(gate.psycopg, "Connection", IdentityProbe)
    monkeypatch.setenv(DSN, "")
    control = IdentityProbe(1)
    observed = module.ObservedConnection(IdentityProbe(2))
    repo = module.lifecycle.repository("")
    repo._connection = observed
    return gate, SimpleNamespace(
        nodeid=f"tests/test_{request.param}_postgres.py::test_native",
        module=module,
        funcargs={"database": ("", control), "stored": (repo, observed, control, "")},
    )


def test_native_suite_checks_both_sessions_outside_observed_finishes(native_item):
    gate, item = native_item
    _, observed, control, _ = item.funcargs["stored"]
    gate.verify_backend(item)
    expected = ["enter", "SELECT current_schema(), pg_backend_pid()", "exit"]
    assert control.events == observed.native.events == expected
    assert observed.finishes == []


@pytest.mark.parametrize("fault", ["adapter", "detached", "wrapper", "native", "double", "closed"])
def test_native_control_cannot_stand_in_for_repository_connection(native_item, fault):
    from c2hunter_controller.repositories import MemoryRepository

    gate, item = native_item
    repo, observed, control, scoped = item.funcargs["stored"]
    if fault == "adapter":
        repo = MemoryRepository()
    elif fault == "detached":
        repo._connection = item.module.ObservedConnection(observed.native)
    elif fault == "wrapper":
        repo._connection = observed = SimpleNamespace(native=observed.native, closed=False)
    elif fault == "native":
        observed.native = object()
    elif fault == "double":
        # A spec mock passes isinstance and can even delegate the identity query.
        driver = observed.native
        observed.native = Mock(spec=driver, wraps=driver, closed=False, info=driver.info)
    else:
        observed.native.closed = True
    item.funcargs["stored"] = repo, observed, control, scoped
    with pytest.raises(RuntimeError):
        gate.verify_backend(item)


@pytest.mark.parametrize("fault", ["control", "shared", "same-pid", "other-schema"])
def test_native_sessions_must_be_independent_in_one_schema(native_item, fault):
    gate, item = native_item
    repo, observed, control, scoped = item.funcargs["stored"]
    if fault == "control":
        item.funcargs["stored"] = repo, observed, IdentityProbe(3), scoped
    elif fault == "shared":
        observed.native = control
    elif fault == "same-pid":
        observed.native.info.backend_pid = control.info.backend_pid
    else:
        observed.native.schema = "lifecycle_" + "b" * 32
    with pytest.raises(RuntimeError):
        gate.verify_backend(item)


@pytest.fixture(scope="module")
def native_cases(tmp_path_factory):
    """Collect real identities independently of the gate, without running fixtures."""
    root = str(tmp_path_factory.mktemp("collection"))
    suites = {f"tests/test_{name}_postgres.py": defaultdict(list) for name in NATIVE_SUITES}
    result = subprocess.run(
        [
            sys.executable,
            "-B",
            "-s",
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "--rootdir=controller",
            "--collect-only",
            "-q",
            *("controller/" + suite for suite in suites),
        ],
        cwd=ROOT,
        env={
            "HOME": root,
            "TMPDIR": root,
            "PATH": os.defpath,
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        },
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    for line in result.stdout.splitlines():
        suite, _, case = line.partition("::")
        if suite in suites:
            name, bracket, param = case.partition("[")
            ids = suites[suite][name]
            if bracket:
                ids.append(param.removesuffix("]"))
    return suites


@pytest.fixture
def matrix(tmp_path, native_cases):
    """A synthetic collection to exercise real pytest reports, not native PG evidence."""
    (tmp_path / "tools").mkdir()
    (tmp_path / SCRIPT).write_bytes((ROOT / SCRIPT).read_bytes())
    tests = tmp_path / "controller/tests"
    tests.mkdir(parents=True)
    for suite, cases in native_cases.items():
        lines = ["import pytest"]
        for name, ids in cases.items():
            if ids:
                lines.append(f"@pytest.mark.parametrize('i', {ids!r})")
            lines.append(f"def {name}({'i' if ids else ''}): pass")
        (tmp_path / "controller" / suite).write_text("\n".join(lines) + "\n")
    shared = "".join(
        "@pytest.mark.parametrize('adapter', ['memory', 'sqlite', 'postgres'])\n"
        f"def {case}(adapter): pass\n"
        for case in SHARED_CASES
    )
    (tests / "test_repository_contracts.py").write_text(
        f"import pytest\n{shared}"
        "def test_sqlite_delete_rollback_and_reuse(): pass\n"
        "@pytest.mark.parametrize('failure', [False, True])\n"
        "def test_sqlite_delete_borrows_an_active_transaction(failure): pass\n"
        "@pytest.mark.parametrize('fault', ['update-abort', 'commit-busy'])\n"
        "def test_sqlite_signature_delete_after_failed_patch(fault): pass\n"
        "@pytest.mark.parametrize('failure', [False, True])\n"
        "def test_sqlite_signature_save_borrows_an_active_transaction(failure): pass\n"
    )
    (tests / "test_result_publication.py").write_text(
        "import pytest\n@pytest.mark.parametrize('adapter', ['memory', 'sqlite', 'postgres'])\n"
        f"def {PUBLICATION_CASE}(adapter): pass\n"
    )
    (tests / "conftest.py").write_text(
        textwrap.dedent(
            """\
            import json, os, pytest
            from pathlib import Path
            from tools import repository_contracts as gate

            path = Path(os.environ['H2H3_PG_FIXTURE'])
            assert path.stat().st_mode & 0o777 == 0o600
            assert path.parent.stat().st_mode & 0o777 == 0o700
            dsn = os.environ['C2H_TEST_OWNED_POSTGRES_DSN']
            assert json.loads(path.read_text()) == {'dsn': dsn}
            assert 'PGPASSWORD' not in os.environ and 'DATABASE_URL' not in os.environ
            Path('seen').write_text(str(path.parent))
            fault = Path('fault').read_text()
            if fault != 'no-native-fixture':
                # Isolate inventory admission from the independent native-connection guard.
                def observe(item):
                    assert item.name != 'test_sqlite_delete_rollback_and_reuse'
                    if item.name == 'test_extra_native':
                        Path('extra-checked').touch()
                gate.verify_backend = observe

            def pytest_collection_modifyitems(config, items):
                if fault == 'empty':
                    items.clear()
                elif fault == 'deselect':
                    config.hook.pytest_deselected(items=[items.pop(0)])
                elif fault == 'silent-drop':
                    items.pop(0)
                elif fault == 'duplicate':
                    items.append(items[-1])

            @pytest.fixture(autouse=True)
            def control(request):
                if request.node.name == 'test_signature_delete_http[postgres]':
                    if fault == 'skip': pytest.skip(dsn)
                    if fault == 'xfail': pytest.xfail(dsn)
                    if fault == 'exit-zero': pytest.exit(dsn, returncode=0)
                    if fault == 'zero-receipt':
                        path.with_name('passed').write_text('0')
                        pytest.exit(dsn, returncode=0)
                    if fault == 'error': raise RuntimeError(dsn)
                yield
                if fault == 'teardown': raise RuntimeError(dsn)
            """
        )
    )
    return tmp_path


def test_launcher_rejects_equal_count_native_parameter_substitution(matrix):
    (matrix / "fault").write_text("none")
    path = matrix / "controller/tests/test_candidate_result_postgres.py"
    source = path.read_text()
    assert source.count("'rollback-get_candidates'") == 1
    path.write_text(source.replace("'rollback-get_candidates'", "'replacement'"))
    result = run_gate(matrix, **{DSN: f"host='{matrix}/absent' dbname=owned"})
    assert result.returncode != 0
    assert "pytest exit 0" in result.stderr


@pytest.mark.parametrize(
    "case",
    [
        *SHARED_CASES,
        "test_sqlite_delete_rollback_and_reuse",
        "test_sqlite_delete_borrows_an_active_transaction",
        "test_sqlite_signature_delete_after_failed_patch",
        "test_sqlite_signature_save_borrows_an_active_transaction",
    ],
)
def test_launcher_rejects_substitution_of_repository_contracts(matrix, case):
    (matrix / "fault").write_text("none")
    path = matrix / "controller/tests/test_repository_contracts.py"
    source = path.read_text()
    assert source.count(case) == 1
    path.write_text(source.replace(case, "test_replacement"))
    result = run_gate(matrix, **{DSN: f"host='{matrix}/absent' dbname=owned"})
    assert result.returncode != 0
    assert "pytest exit 0" in result.stderr


@pytest.mark.parametrize("backend", ["memory", "sqlite", "postgres"])
def test_launcher_rejects_equal_count_publication_substitution(matrix, backend):
    (matrix / "fault").write_text("none")
    path = matrix / "controller/tests/test_result_publication.py"
    source = path.read_text()
    assert source.count(repr(backend)) == 1
    path.write_text(source.replace(repr(backend), "'replacement'"))
    result = run_gate(matrix, **{DSN: f"host='{matrix}/absent' dbname=owned"})
    assert result.returncode != 0
    assert "pytest exit 0" in result.stderr


def test_launcher_accepts_and_checks_additional_native_cases(matrix):
    (matrix / "fault").write_text("none")
    path = matrix / "controller/tests/test_detector_preset_postgres.py"
    path.write_text(path.read_text() + "def test_extra_native(): pass\n")
    result = run_gate(matrix, **{DSN: f"host='{matrix}/absent' dbname=owned"})
    assert result.returncode == 0, result.stderr
    assert (matrix / "extra-checked").exists()


def test_launcher_rejects_external_deselection_instead_of_reporting_success(matrix):
    (matrix / "fault").write_text("none")
    result = run_gate(
        matrix,
        **{DSN: f"host='{matrix}/absent' dbname=owned", "PYTEST_ADDOPTS": "-k not_a_cell"},
    )
    assert result.returncode != 0 and "PYTEST_ADDOPTS" in result.stderr
    assert not (matrix / "seen").exists()


@pytest.mark.parametrize(
    "fault",
    [
        "none",
        "no-native-fixture",
        "empty",
        "deselect",
        "silent-drop",
        "duplicate",
        "skip",
        "xfail",
        "error",
        "exit-zero",
        "zero-receipt",
        "teardown",
        "missing-cell",
        "zero-native-suite",
    ],
)
def test_launcher_requires_complete_passing_collection_and_private_fixture(matrix, fault):
    (matrix / "fault").write_text(fault)
    tests = matrix / "controller/tests"
    if fault == "missing-cell":
        path = tests / "test_repository_contracts.py"
        path.write_text(path.read_text().replace(", 'sqlite'", ""))
    elif fault == "zero-native-suite":
        (tests / "test_candidate_result_postgres.py").write_text(
            "def test_postgres_result_signature_and_static_contract(): pass\n"
        )
    result = run_gate(
        matrix,
        **{
            DSN: f"host='{matrix}/absent' user=fixture dbname=owned password={CANARY}",
            "H2H3_PG_FIXTURE": "never-borrow-this",
            "PGPASSWORD": CANARY,
            "DATABASE_URL": CANARY,
        },
    )
    assert CANARY not in result.stdout + result.stderr
    assert (matrix / "seen").exists(), result.stderr
    assert not Path((matrix / "seen").read_text()).exists()
    assert (result.returncode == 0) == (fault == "none"), result.stderr
    if fault in ("skip", "xfail", "error"):
        assert "test_signature_delete_http[postgres]" in result.stderr
    if fault == "none":
        for adapter in ("memory", "sqlite", "postgres"):
            for case in SHARED_CASES:
                assert f"{case}[{adapter}]" in result.stdout
            assert f"{PUBLICATION_CASE}[{adapter}]" in result.stdout
