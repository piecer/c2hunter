"""Exercise the static Controller gate on local, non-executable source fixtures."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = "c2hunter_controller"


@pytest.fixture
def gate(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    from tools import check_controller_structure

    return check_controller_structure


def test_current_controller_gate_runs_as_a_script_without_product_imports(tmp_path):
    result = subprocess.run(
        [sys.executable, "-B", "-S", str(ROOT / "tools/check_controller_structure.py")],
        cwd=tmp_path,
        env={"PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Controller structure OK" in result.stdout


def test_resolved_debt_must_be_removed_from_the_exceptions(gate):
    paths, errors = gate._inventory(gate.ROOT)
    assert not errors
    trees, errors = gate._parse_sources(gate.ROOT, paths)
    assert not errors
    edges, errors = gate._runtime_edges(paths, trees)
    assert not errors
    assert gate.LEGACY_SELECTIONS == {
        (e.source, e.scope, f"{e.target}.{e.member}")
        for e in edges
        if e.source not in gate.ASSEMBLY and e.member in gate.IMPLEMENTATIONS
    }
    cyclic = gate._cyclic_edges(edges)
    eager = {(e.source, e.target) for e in edges if not e.deferred}
    assert gate.LEGACY_EAGER == cyclic & eager
    assert gate.LEGACY_DEFERRED == cyclic - eager


def package(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / PACKAGE
    for name, source in {"__init__.py": "", **files}.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    return root


@pytest.mark.parametrize("module", ["c2_evaluation_publication", "c2_evaluation"])
def test_offline_publication_is_a_dedicated_composition_root(gate, tmp_path, module):
    root = package(
        tmp_path,
        {
            "repositories.py": "class SQLiteRepository: pass",
            f"{module}.py": "from .repositories import SQLiteRepository",
        },
    )
    expected = (
        []
        if module == "c2_evaluation_publication"
        else [
            "c2_evaluation.py:1: forbidden implementation import: "
            "c2hunter_controller.repositories.SQLiteRepository"
        ]
    )
    assert gate.check_structure(root) == expected


def test_does_not_execute_sources_or_require_third_party_imports(gate, tmp_path):
    root = package(tmp_path, {"view.py": "import absent_dependency\nraise RuntimeError()"})
    assert gate.check_structure(root) == []


def test_empty_inventory_and_invalid_sources_fail_closed(gate, tmp_path):
    assert gate.check_structure(tmp_path) == ["controller source inventory is empty"]
    assert gate.check_structure(package(tmp_path, {"blank.py": "\n"})) == [
        "controller source inventory is empty"
    ]
    root = package(tmp_path, {"bad.py": "def incomplete(", "other.py": "\x00"})
    assert gate.check_structure(root) == [
        "bad.py: invalid Python source",
        "other.py: invalid Python source",
    ]


def test_source_and_directory_symlinks_are_not_followed(gate, tmp_path):
    root = package(tmp_path, {"ok.py": "pass"})
    (root / "link.py").symlink_to(tmp_path / "missing.py")
    (root / "nested").symlink_to(tmp_path, target_is_directory=True)
    assert gate.check_structure(root) == [
        "link.py: source must be a regular file",
        "nested: source directory must not be a symlink",
    ]
    assert gate.check_structure(root / "nested") == [".: source root must be a regular directory"]


@pytest.mark.parametrize("directory", [False, True])
def test_read_errors_are_not_silent_or_os_dependent(gate, tmp_path, monkeypatch, directory):
    root = package(tmp_path, {"api/view.py": "from ..app import create_app"})
    original = os.scandir if directory else Path.open
    blocked = root / ("api" if directory else "api/view.py")

    def deny(path, *args, **kwargs):
        if path == blocked:
            raise PermissionError("private detail")
        return original(path, *args, **kwargs)

    if directory:
        monkeypatch.setattr(os, "scandir", deny)
        assert gate.check_structure(root) == ["api: cannot enumerate source directory"]
    else:
        monkeypatch.setattr(Path, "open", deny)
        assert gate.check_structure(root) == ["api/view.py: cannot read Python source"]


def test_only_untracked_top_level_app_merge_copies_are_excluded(gate, tmp_path, monkeypatch):
    root = package(
        tmp_path,
        {
            **{f"app_{kind}_12.py": "!!" for kind in ("BACKUP", "BASE", "LOCAL", "REMOTE")},
            "nested/app_BASE_12.py": "!!",
            "app_LOCAL_other.py": "!!",
            "new.py": "!!",
        },
    )
    monkeypatch.setattr(gate, "tracked_files", lambda directory: [directory / "app_BASE_12.py"])
    assert gate.check_structure(root) == [
        "app_BASE_12.py: invalid Python source",
        "app_LOCAL_other.py: invalid Python source",
        "nested/app_BASE_12.py: invalid Python source",
        "new.py: invalid Python source",
    ]


def test_uncertain_merge_copy_tracking_fails_closed(gate, tmp_path, monkeypatch):
    root = package(tmp_path, {"app.py": "pass", "app_REMOTE_12.py": "!!"})

    def unavailable(_root):
        raise OSError("unavailable")

    monkeypatch.setattr(gate, "tracked_files", unavailable)
    assert gate.check_structure(root) == ["cannot determine tracked Controller merge copies"]


def test_rejects_duplicate_modules_and_oversize_sources(gate, tmp_path, monkeypatch):
    root = package(tmp_path, {"same.py": "pass", "same/__init__.py": "pass"})
    assert gate.check_structure(root) == ["duplicate module: c2hunter_controller.same"]
    (root / "same.py").unlink()
    monkeypatch.setattr(gate, "MAX_SOURCE_BYTES", 3)
    assert gate.check_structure(root) == ["same/__init__.py: source exceeds byte limit"]


@pytest.mark.parametrize(
    "path,source,line",
    [
        ("view_api.py", "from .app import create_app as build", 1),
        ("new_service.py", "import sys, c2hunter_controller.app as entry", 1),
        ("new_read.py", "from c2hunter_controller import app as entry", 1),
        ("_new_storage.py", "def load():\n    from . import app", 2),
        ("api/__init__.py", "if enabled:\n    from ..app import create_app as factory", 2),
        (
            "nested/other.py",
            "import typing as t\nif not t.TYPE_CHECKING:\n    from .. import app",
            3,
        ),
        (
            "leaf.py",
            "from typing import TYPE_CHECKING as TC\nif TC: pass\nelse: from . import app",
            3,
        ),
    ],
)
def test_controller_cannot_import_app_at_runtime(gate, tmp_path, path, source, line):
    root = package(tmp_path, {"app.py": "pass", path: source})
    assert gate.check_structure(root) == [
        f"{path}:{line}: forbidden runtime import: c2hunter_controller.app"
    ]


def test_type_guards_protocols_and_conditional_package_exports_are_allowed(gate, tmp_path):
    root = package(
        tmp_path,
        {
            "app.py": "from . import _candidate_result_storage",
            "production.py": "from . import _candidate_result_storage",
            "repositories.py": "class Repository: pass",
            "_candidate_result_storage.py": (
                "import typing as t\nfrom .repositories import Repository as Port\n"
                "if t.TYPE_CHECKING:\n    from .production import PostgresRepository\n"
                "    from .repositories import MemoryRepository, SQLiteRepository\n"
                "    from . import app"
            ),
            "ports/__init__.py": (
                "from typing import TYPE_CHECKING as TC\nif not TC:\n"
                "    from ..repositories import Repository as Port\n"
                "else:\n    from ..production import PostgresRepository as Adapter"
            ),
            "reader.py": (
                "from typing import TYPE_CHECKING as TC\nfrom .ports import Port\n"
                "if TC:\n    from .ports import Adapter"
            ),
        },
    )
    assert gate.check_structure(root) == []


@pytest.mark.parametrize(
    "source",
    [
        "from ..outside import Bad",
        "from . import missing",
        "import c2hunter_controller.missing",
        "from .nested import Local",
    ],
)
def test_unresolved_controller_modules_fail(gate, tmp_path, source):
    root = package(
        tmp_path,
        {"api.py": source, "nested/__init__.py": "def function():\n    class Local: pass"},
    )
    assert gate.check_structure(root)[0].startswith("api.py:1: unresolved internal module:")


@pytest.mark.parametrize(
    "path,source,forbidden",
    [
        ("new_api.py", "from .production import PostgresRepository as Pg", "PostgresRepository"),
        (
            "new_read.py",
            "from .repositories import Repository, SQLiteRepository",
            "SQLiteRepository",
        ),
        (
            "new_service.py",
            "from c2hunter_controller.repositories import MemoryRepository as M",
            "MemoryRepository",
        ),
        ("_new_storage.py", "def choose():\n    from . import production as db", "production"),
        ("new_worker.py", "import c2hunter_controller.repositories as db", "repositories"),
        ("nested/__init__.py", "if feature:\n    from ..repositories import *", "repositories.*"),
        (
            "new_api.py",
            "from .minio_blob_store import *\nfactory = MinioBlobStore",
            "minio_blob_store.*",
        ),
        ("operations_api.py", "from .production import PostgresRepository", "PostgresRepository"),
        (
            "ai_investigation_store.py",
            "def _backend():\n    from .production import PostgresRepository",
            "PostgresRepository",
        ),
        ("operations_api.py", "from .production import MinioBlobStore", "MinioBlobStore"),
        ("operations_api.py", "from .repositories import MemoryRepository", "MemoryRepository"),
        (
            "nested/operations_api.py",
            "from ..production import PostgresRepository",
            "PostgresRepository",
        ),
        (
            "ai_investigation_store.py",
            "from .production import PostgresRepository",
            "PostgresRepository",
        ),
        (
            "ai_investigation_store.py",
            "def other():\n    from .production import PostgresRepository",
            "PostgresRepository",
        ),
        (
            "ai_investigation_store.py",
            "class _backend:\n    from .production import PostgresRepository",
            "PostgresRepository",
        ),
        (
            "ai_investigation_evaluation.py",
            "def evaluate_pair():\n    from .repositories import SQLiteRepository",
            "SQLiteRepository",
        ),
        (
            "new_api.py",
            "from .operations_api import PostgresRepository as PG",
            "PostgresRepository",
        ),
    ],
)
def test_implementation_selection_is_not_a_module_or_filename_exemption(
    gate, tmp_path, path, source, forbidden
):
    root = package(
        tmp_path,
        {
            "production.py": "pass",
            "repositories.py": "pass",
            "minio_blob_store.py": "class MinioBlobStore: pass",
            "operations_api.py": "pass",
            path: source,
        },
    )
    (error,) = gate.check_structure(root)
    assert error.startswith(f"{path}:")
    assert "forbidden implementation import:" in error and error.endswith(forbidden)


def test_only_the_existing_scoped_import_is_grandfathered_once(gate, tmp_path, capsys):
    root = package(
        tmp_path,
        {
            "production.py": "pass",
            "auth_reconcile.py": (
                "def configured_reader():\n    from .production import PostgresRepository"
            ),
            "app.py": "from .production import PostgresRepository",
            "migrate.py": "from .production import MinioBlobStore",
            "ai_worker.py": "from .production import PostgresRepository",
        },
    )
    assert gate.check_structure(root) == []
    with (root / "auth_reconcile.py").open("a", encoding="utf-8") as stream:
        stream.write("\n    from .production import PostgresRepository")
    assert gate.main(root) == 1
    assert "auth_reconcile.py:3: forbidden implementation import" in capsys.readouterr().out


@pytest.mark.parametrize("member", ["Adapter as Impl", "*"])
def test_assembly_cannot_reexport_implementations_to_api(gate, tmp_path, member):
    root = package(
        tmp_path,
        {
            "production.py": "pass",
            "ai_worker.py": (
                "if enabled:\n    from .production import PostgresRepository as Adapter"
            ),
            "new_api.py": f"from .ai_worker import {member}",
        },
    )
    (error,) = gate.check_structure(root)
    assert error.startswith("new_api.py:1: forbidden implementation import:")


def test_absolute_implementation_import_still_blocks_assembly_star_export(gate, tmp_path):
    root = package(
        tmp_path,
        {
            "production.py": "pass",
            "ai_worker.py": "import c2hunter_controller.production",
            "view_api.py": "from .ai_worker import *",
        },
    )
    assert gate.check_structure(root) == [
        f"view_api.py:1: forbidden implementation import: {PACKAGE}.ai_worker.*"
    ]


@pytest.mark.parametrize(
    "source,line,symbol",
    [
        (
            "from . import minio_blob_store as m; Storage = m.MinioBlobStore",
            1,
            "minio_blob_store.MinioBlobStore",
        ),
        (
            "from . import ai_worker as db; Backend = db.PostgresRepository",
            1,
            "ai_worker.PostgresRepository",
        ),
        (
            "import c2hunter_controller.minio_blob_store\n"
            "def build(): return c2hunter_controller.minio_blob_store.MinioBlobStore()",
            2,
            "minio_blob_store.MinioBlobStore",
        ),
        (
            "import c2hunter_controller.ai_worker as worker\nif enabled: Backend = worker.Adapter",
            2,
            "ai_worker.Adapter",
        ),
        (
            "def build():\n    from c2hunter_controller import ai_worker\n"
            "    return ai_worker.Adapter()",
            3,
            "ai_worker.Adapter",
        ),
    ],
)
def test_qualified_implementation_selection(gate, tmp_path, source, line, symbol):
    root = package(
        tmp_path,
        {
            "production.py": "pass",
            "minio_blob_store.py": "class MinioBlobStore: pass",
            "ai_worker.py": (
                "from .production import PostgresRepository\n"
                "if enabled: from .production import PostgresRepository as Adapter"
            ),
            "view_api.py": source,
        },
    )
    assert gate.check_structure(root) == [
        f"view_api.py:{line}: forbidden implementation import: {PACKAGE}.{symbol}"
    ]


def test_qualified_uses_preserve_facade_helpers_typing_and_assembly(gate, tmp_path):
    root = package(
        tmp_path,
        {
            "minio_blob_store.py": "class MinioBlobStore: pass",
            "production.py": (
                "from c2hunter_controller import minio_blob_store as _minio_blob_store\n"
                "MinioBlobStore = _minio_blob_store.MinioBlobStore"
            ),
            "ai_worker.py": "from .production import PostgresRepository as Adapter",
            "app.py": "from . import ai_worker as db\nBackend = db.Adapter",
            "view_api.py": (
                "import typing as t\nfrom . import minio_blob_store as m, ai_worker as db\n"
                "from .repositories import Repository as Port\n"
                "import elsewhere as external\n"
                "if t.TYPE_CHECKING: Storage = m.MinioBlobStore\n"
                "if not t.TYPE_CHECKING: helper = m._is_missing_object_error\n"
                "else: Backend = db.Adapter\n"
                "run = db.run\nOther = external.PostgresRepository"
            ),
            "repositories.py": "class Repository: pass",
        },
    )
    assert gate.check_structure(root) == []
    with (root / "production.py").open("a", encoding="utf-8") as stream:
        stream.write("\nExtra = _minio_blob_store.MinioBlobStore")
    assert gate.check_structure(root) == [
        f"production.py:3: forbidden implementation import: {PACKAGE}."
        "minio_blob_store.MinioBlobStore"
    ]


@pytest.mark.parametrize(
    "worker,consumer,line,symbol",
    [
        (
            "if enabled:\n    from . import minio_blob_store as m\n    Adapter = m.MinioBlobStore",
            "from .ai_worker import Adapter as Storage",
            1,
            "ai_worker.Adapter",
        ),
        (
            "from .production import PostgresRepository as P\nAdapter = P if enabled else None",
            "from . import ai_worker as worker\nBackend = worker.Adapter",
            2,
            "ai_worker.Adapter",
        ),
        (
            "import c2hunter_controller.production as db\nAdapter: type = db.PostgresRepository",
            "import c2hunter_controller.ai_worker as w\nBackend = w.Adapter",
            2,
            "ai_worker.Adapter",
        ),
        (
            "if enabled: from .production import PostgresRepository as Adapter",
            "import c2hunter_controller as pkg\nBackend = pkg.ai_worker.Adapter",
            2,
            "ai_worker.Adapter",
        ),
        (
            "if enabled: from .production import PostgresRepository as Adapter",
            "from . import ai_worker as worker\ndef build():\n    db = worker\n"
            "    return db.Adapter()",
            4,
            "ai_worker.Adapter",
        ),
        (
            "if enabled: from .production import PostgresRepository as Adapter",
            "from . import migrate as entry\nBackend = entry.Reexport",
            2,
            "migrate.Reexport",
        ),
    ],
)
def test_conditional_implementation_aliases_cannot_escape_assembly(
    gate, tmp_path, worker, consumer, line, symbol
):
    root = package(
        tmp_path,
        {
            "production.py": "pass",
            "minio_blob_store.py": "class MinioBlobStore: pass",
            "ai_worker.py": worker,
            "migrate.py": "if enabled: from .ai_worker import Adapter as Reexport",
            "view_api.py": consumer,
        },
    )
    assert gate.check_structure(root) == [
        f"view_api.py:{line}: forbidden implementation import: {PACKAGE}.{symbol}"
    ]


@pytest.mark.parametrize(
    "source",
    [
        "from .relay import storage as m\nStorage = m.MinioBlobStore",
        "import c2hunter_controller.relay as relay\nStorage = relay.storage.MinioBlobStore",
    ],
)
def test_conditional_module_reexport_is_checked_at_selection(gate, tmp_path, source):
    root = package(
        tmp_path,
        {
            "minio_blob_store.py": "class MinioBlobStore: pass",
            "relay/__init__.py": "if enabled: from .. import minio_blob_store as storage",
            "view_api.py": source,
            "helper.py": "from .relay import storage as m\nhelper = m._is_missing_object_error",
        },
    )
    assert gate.check_structure(root) == [
        f"view_api.py:2: forbidden implementation import: {PACKAGE}.minio_blob_store.MinioBlobStore"
    ]


@pytest.mark.parametrize(
    "consumer,statement,receiver",
    [
        ("early_api.py", "from . import relay", "relay.storage"),
        ("view_api.py", "from . import relay", "relay.storage"),
        ("direct_api.py", "from .relay import storage", "storage"),
    ],
)
def test_assigned_module_selection_is_independent_of_filename(
    gate, tmp_path, consumer, statement, receiver
):
    root = package(
        tmp_path,
        {
            "production.py": "class MinioBlobStore: pass",
            "ai_worker.py": "from .production import MinioBlobStore",
            "relay/__init__.py": "from .. import ai_worker\nstorage = ai_worker",
            consumer: f"{statement}\nSelected = {receiver}.MinioBlobStore",
        },
    )
    assert gate.check_structure(root) == [
        f"{consumer}:2: forbidden implementation import: {PACKAGE}.ai_worker.MinioBlobStore"
    ]


@pytest.mark.parametrize("path", ["storage.py", "storage/__init__.py"])
@pytest.mark.parametrize(
    "statement,receiver",
    [
        ("from .storage import storage", "storage"),
        ("from c2hunter_controller.storage import storage as db", "db"),
    ],
)
@pytest.mark.parametrize(
    "export,selection,errors",
    [
        (
            "ai_worker",
            "Adapter",
            [f"view_api.py:2: forbidden implementation import: {PACKAGE}.ai_worker.Adapter"],
        ),
        ("contracts", "backend.Adapter", []),
    ],
)
def test_same_name_import_follows_the_export_not_the_container(
    gate, tmp_path, path, statement, receiver, export, selection, errors
):
    root = package(
        tmp_path,
        {
            "production.py": "class MinioBlobStore: pass",
            "ai_worker.py": "from .production import MinioBlobStore as Adapter",
            "safe.py": "class Adapter: pass",
            "contracts.py": "from . import safe as backend",
            path: (
                "from c2hunter_controller import ai_worker, contracts\n"
                f"backend = ai_worker\nstorage = {export}"
            ),
            "view_api.py": f"{statement}\nSelected = {receiver}.{selection}",
        },
    )
    assert gate.check_structure(root) == errors


@pytest.mark.parametrize("child", ["other", "storage"])
def test_from_import_preserves_real_child_modules(gate, tmp_path, child):
    root = package(
        tmp_path,
        {
            "storage/__init__.py": "pass",
            f"storage/{child}.py": "class MinioBlobStore: pass",
            "view_api.py": f"from .storage import {child} as db\nSelected = db.MinioBlobStore",
        },
    )
    assert gate.check_structure(root) == [
        f"view_api.py:2: forbidden implementation import: {PACKAGE}.storage.{child}.MinioBlobStore"
    ]


@pytest.mark.parametrize(
    "statement,receiver",
    [
        ("from .exchange import db as store", "store"),
        ("from . import exchange", "exchange.db"),
        ("from . import exchange", "exchange.bridge.backend"),
    ],
)
def test_assigned_module_follows_transitive_reexports(gate, tmp_path, statement, receiver):
    root = package(
        tmp_path,
        {
            "production.py": "class MinioBlobStore: pass",
            "ai_worker.py": "from .production import MinioBlobStore as Adapter",
            "relay/__init__.py": "from .. import ai_worker\nstorage = ai_worker",
            "bridge.py": (
                "from .relay import storage as origin\n"
                "backend: object = origin if enabled else None"
            ),
            "exchange/__init__.py": "from .. import bridge\ndb = bridge.backend",
            "view_api.py": f"{statement}\ndef build(): return local.Adapter()\nlocal = {receiver}",
        },
    )
    assert gate.check_structure(root) == [
        f"view_api.py:2: forbidden implementation import: {PACKAGE}.ai_worker.Adapter"
    ]


def test_assigned_module_cycle_only_reports_real_import_edges_and_selection(gate, tmp_path):
    root = package(
        tmp_path,
        {
            "production.py": "class MinioBlobStore: pass",
            "ai_worker.py": "from .production import MinioBlobStore",
            "first.py": (
                "from . import ai_worker\nfrom .second import rebound\n"
                "storage = ai_worker if enabled else rebound"
            ),
            "second.py": "from .first import storage\nrebound = storage",
            "view_api.py": "from .second import rebound\nSelected = rebound.MinioBlobStore",
        },
    )
    assert gate.check_structure(root) == [
        "first.py:2: new runtime import cycle edge: first -> second",
        "second.py:1: new runtime import cycle edge: second -> first",
        f"view_api.py:2: forbidden implementation import: {PACKAGE}.ai_worker.MinioBlobStore",
    ]


def test_assigned_modules_preserve_helpers_typing_and_local_scope(gate, tmp_path):
    root = package(
        tmp_path,
        {
            "minio_blob_store.py": "class MinioBlobStore: pass",
            "relay/__init__.py": (
                "from typing import TYPE_CHECKING as TC\nfrom .. import minio_blob_store as m\n"
                "storage = m\nif TC: hidden = m\nelse: import external as hidden\n"
                "import external as local\ndef build(): local = m\nclass Wrapper: local = m"
            ),
            "view_api.py": (
                "import typing as t\nfrom . import relay\nfrom .relay import storage as db\n"
                "helper = db._is_missing_object_error\n"
                "other = relay.storage._is_missing_object_error\n"
                "if t.TYPE_CHECKING: Selected = db.MinioBlobStore\n"
                "External = relay.hidden.MinioBlobStore\nOther = relay.local.MinioBlobStore"
            ),
        },
    )
    assert gate.check_structure(root) == []


def test_assembly_local_and_typing_only_aliases_do_not_taint_protocols(gate, tmp_path):
    root = package(
        tmp_path,
        {
            "production.py": "pass",
            "repositories.py": "class Repository: pass",
            "ai_worker.py": (
                "from typing import TYPE_CHECKING as TC\n"
                "from .production import PostgresRepository as PG\n"
                "from .repositories import Repository as Port\n"
                "if TC: Adapter = PG\nelse: Adapter = Port\n"
                "def build():\n    Adapter = PG\n    return Adapter()"
            ),
            "view_api.py": (
                "from . import ai_worker as db\nProtocol = db.Adapter\n"
                "def helper():\n    import elsewhere as other\n    return other.PG\n"
                "def run():\n    from . import ai_worker as other\n    return other.build()"
            ),
        },
    )
    assert gate.check_structure(root) == []


@pytest.mark.parametrize(
    "first,second",
    [
        ("from . import second as s", "import c2hunter_controller.first as f"),
        ("from .second import B", "def load():\n    from ..first import A"),
        ("from .second import B", "if enabled:\n    from ..first import A as B"),
        (
            "from .second import B",
            "import typing as t\nif t.TYPE_CHECKING: pass\nelse: from ..first import A as B",
        ),
    ],
)
def test_runtime_cycle_includes_function_imports_and_conditional_reexports(
    gate, tmp_path, first, second
):
    root = package(tmp_path, {"first.py": first, "second/__init__.py": "B = None\n" + second})
    errors = gate.check_structure(root)
    assert any("runtime import cycle" in error and "first -> second" in error for error in errors)
    assert any("runtime import cycle" in error and "second -> first" in error for error in errors)


@pytest.mark.parametrize(
    "statement",
    [
        "from .sub.inner.leaf import Model",
        "import c2hunter_controller.sub.inner.leaf as models",
        "def load():\n    from .sub.inner import leaf",
    ],
)
@pytest.mark.parametrize("parent", ["sub", "sub.inner"])
def test_descendant_import_initializes_each_external_package(gate, tmp_path, statement, parent):
    init = parent.replace(".", "/") + "/__init__.py"
    root = package(
        tmp_path,
        {
            "view_api.py": statement + "\nclass View: pass",
            "sub/__init__.py": "pass",
            "sub/inner/__init__.py": "pass",
            "sub/inner/leaf.py": "class Model: pass",
            init: "from c2hunter_controller.view_api import View",
        },
    )
    errors = gate.check_structure(root)
    assert any(f"runtime import cycle edge: view_api -> {parent}" in e for e in errors)
    assert any(f"runtime import cycle edge: {parent} -> view_api" in e for e in errors)


def test_initializer_reexports_and_sibling_imports_do_not_reinitialize_package(gate, tmp_path):
    root = package(
        tmp_path,
        {
            "view_api.py": "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n"
            "    from .sub.leaf import Model\nclass View: pass",
            "sub/__init__.py": "from ..view_api import View\nfrom .leaf import Model",
            "sub/leaf.py": "from .base import Base\nclass Model(Base): pass",
            "sub/base.py": "class Base: pass",
        },
    )
    assert gate.check_structure(root) == []


@pytest.mark.parametrize("scope", ["", "class Wrapper:\n    "])
def test_existing_local_cycle_cannot_become_eager(gate, tmp_path, scope):
    root = package(
        tmp_path,
        {
            "network_ai.py": "def f():\n    from .network_numeric_evidence import scalar",
            "network_numeric_evidence.py": "from .network_ai import Pattern",
        },
    )
    assert gate.check_structure(root) == []
    (root / "network_ai.py").write_text(
        f"{scope}from .network_numeric_evidence import scalar", encoding="utf-8"
    )
    (error,) = gate.check_structure(root)
    assert "runtime import cycle" in error and "network_ai -> network_numeric_evidence" in error


def test_new_chord_within_an_existing_component_is_a_new_cycle(gate, tmp_path):
    root = package(
        tmp_path,
        {
            "ai_analysis.py": "from . import ai_gateway, c2_diagnostics",
            "ai_gateway.py": "def f():\n    from . import ai_analysis",
            "c2_diagnostics.py": "def g():\n    from . import ai_gateway",
        },
    )
    assert gate.check_structure(root) == []
    with (root / "c2_diagnostics.py").open("a", encoding="utf-8") as stream:
        stream.write("\n    from . import ai_analysis")
    assert gate.check_structure(root) == [
        "c2_diagnostics.py:3: new runtime import cycle edge: c2_diagnostics -> ai_analysis"
    ]


def test_new_cycle_can_close_through_grandfathered_edges(gate, tmp_path):
    root = package(
        tmp_path,
        {
            "auth_store_audit.py": "def validate():\n    from . import auth_store_jobs",
            "auth_store_jobs.py": "from . import auth_store_audit, new",
            "new.py": "from . import auth_store_audit",
        },
    )
    assert gate.check_structure(root) == [
        "auth_store_jobs.py:1: new runtime import cycle edge: auth_store_jobs -> new",
        "new.py:1: new runtime import cycle edge: new -> auth_store_audit",
    ]
