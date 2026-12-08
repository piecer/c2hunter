"""The analysis dependency gate runs statically, without importing product modules."""

import importlib.util
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def checker():
    path = ROOT / "tools" / "check_analysis_structure.py"
    assert path.is_file(), "The analysis dependency gate must exist"
    spec = importlib.util.spec_from_file_location("analysis_structure_gate", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def package(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "c2hunter_analysis"
    root.mkdir()
    for name, source in {"__init__.py": "", **files}.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    return root


def test_allows_stdlib_and_local_dependencies_without_executing_code(tmp_path: Path) -> None:
    root = package(
        tmp_path,
        {
            "domain.py": "class Evidence: pass\n",
            "detector.py": (
                "import statistics\nfrom .domain import Evidence\n"
                "raise RuntimeError('analysis modules must not execute during lint')\n"
            ),
        },
    )
    assert checker().check_structure(root) == []


def test_rejects_controller_dependency_inside_function(tmp_path: Path) -> None:
    root = package(
        tmp_path,
        {
            "detector.py": (
                "def build():\n    from c2hunter_controller.schemas import AnalysisParameters\n"
            )
        },
    )
    errors = checker().check_structure(root)
    assert len(errors) == 1
    assert "detector.py:2" in errors[0]
    assert "forbidden dependency: c2hunter_controller.schemas" in errors[0]


@pytest.mark.parametrize(
    "first,second",
    [
        ("from . import second", "from . import first"),
        ("from .second import Value", "from .first import Value"),
        ("import c2hunter_analysis.second", "import c2hunter_analysis.first"),
        ("def load():\n    from .second import Value", "from .first import Value"),
    ],
)
def test_rejects_static_runtime_cycles(tmp_path: Path, first: str, second: str) -> None:
    root = package(tmp_path, {"first.py": first, "second.py": second})
    errors = checker().check_structure(root)
    assert errors == [
        "runtime import cycle: c2hunter_analysis.first -> c2hunter_analysis.second "
        "-> c2hunter_analysis.first"
    ]


def test_type_only_back_reference_is_not_a_runtime_cycle(tmp_path: Path) -> None:
    root = package(
        tmp_path,
        {
            "report.py": "from .details import Sample\nclass Example: pass\n",
            "details.py": (
                "from typing import TYPE_CHECKING as TC\n"
                "if TC:\n    from .report import Example\nclass Sample: pass\n"
            ),
        },
    )
    assert checker().check_structure(root) == []


def test_type_checking_else_branch_remains_a_runtime_edge(tmp_path: Path) -> None:
    root = package(
        tmp_path,
        {
            "first.py": (
                "import typing as t\nif t.TYPE_CHECKING:\n    pass\n"
                "else:\n    from .second import Value\n"
            ),
            "second.py": "from .first import Value",
        },
    )
    assert any("runtime import cycle" in error for error in checker().check_structure(root))


@pytest.mark.parametrize(
    "source",
    [
        "from .missing import Evidence",
        "from . import missing",
        "import c2hunter_analysis.missing",
        "from ..domain import Evidence",
    ],
)
def test_unresolved_internal_imports_fail(tmp_path: Path, source: str) -> None:
    root = package(tmp_path, {"detector.py": source})
    assert checker().check_structure(root), "Missing internal modules cannot silently pass"


@pytest.mark.parametrize("name", ["detector_beacons.py", "_detector_common.py"])
def test_detector_implementation_must_not_import_registry(tmp_path: Path, name: str) -> None:
    root = package(tmp_path, {name: "from .detectors import DEFAULT_DETECTORS", "detectors.py": ""})
    assert checker().check_structure(root) == [
        f"{name}:1: detector implementation imports facade: c2hunter_analysis.detectors"
    ]


@pytest.mark.parametrize("source", ["def incomplete(", "\x00", "\ud800"])
def test_invalid_python_source_has_a_diagnostic(tmp_path: Path, source: str) -> None:
    root = package(tmp_path, {"bad.py": ""})
    (root / "bad.py").write_bytes(source.encode("utf-8", errors="surrogatepass"))
    assert checker().check_structure(root) == ["bad.py: invalid Python source"]


def test_empty_inventory_fails(tmp_path: Path) -> None:
    assert checker().check_structure(tmp_path) == ["analysis source inventory is empty"]


def test_relative_imports_resolve_in_nested_packages(tmp_path: Path) -> None:
    root = package(
        tmp_path,
        {
            "domain.py": "class Evidence: pass\n",
            "family/__init__.py": "from .beacon import Beacon\n",
            "family/beacon.py": "from ..domain import Evidence\nclass Beacon: pass\n",
            "client.py": "from .family import Beacon\n",
        },
    )
    assert checker().check_structure(root) == []


@pytest.mark.parametrize(
    "reexport",
    [
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from ..domain import Evidence\n",
        "import typing as t\nif t.TYPE_CHECKING:\n    if True:\n"
        "        from ..domain import Evidence\n",
        "from typing import TYPE_CHECKING as TC\nif not TC:\n    pass\n"
        "else:\n    from ..domain import Evidence\n",
    ],
)
def test_type_only_package_reexports_do_not_create_runtime_cycles(
    tmp_path: Path, reexport: str
) -> None:
    root = package(
        tmp_path,
        {
            "domain.py": "from . import consumer\nclass Evidence: pass\n",
            "family/__init__.py": reexport,
            "consumer.py": (
                "from typing import TYPE_CHECKING\n"
                "if TYPE_CHECKING:\n    from .family import Evidence\n"
            ),
        },
    )
    assert checker().check_structure(root) == []


@pytest.mark.parametrize(
    "declaration",
    [
        "class Evidence: pass",
        "def Evidence(): pass",
        "async def Evidence(): pass",
        "Evidence = object()",
        "Evidence: object",
    ],
)
def test_module_conditional_declarations_are_package_exports(
    tmp_path: Path, declaration: str
) -> None:
    root = package(
        tmp_path,
        {
            "family/__init__.py": f"if True:\n    {declaration}\n",
            "consumer.py": "from .family import Evidence\n",
        },
    )
    assert checker().check_structure(root) == []


@pytest.mark.parametrize("scope", ["def local()", "async def local()", "class Local"])
def test_local_declarations_are_not_package_exports(tmp_path: Path, scope: str) -> None:
    root = package(
        tmp_path,
        {
            "domain.py": "class Evidence: pass\n",
            "family/__init__.py": (
                f"if True:\n    {scope}:\n        if True:\n"
                "            from ..domain import Evidence\n"
            ),
            "consumer.py": "from .family import Evidence\n",
        },
    )
    assert checker().check_structure(root) == [
        "consumer.py:1: unresolved internal module: c2hunter_analysis.family.Evidence"
    ]


def test_type_only_package_reexports_still_reject_external_dependencies(tmp_path: Path) -> None:
    root = package(
        tmp_path,
        {
            "family/__init__.py": (
                "from typing import TYPE_CHECKING\n"
                "if TYPE_CHECKING:\n    from requests import Evidence\n"
            ),
            "consumer.py": (
                "from typing import TYPE_CHECKING\n"
                "if TYPE_CHECKING:\n    from .family import Evidence\n"
            ),
        },
    )
    assert checker().check_structure(root) == [
        "family/__init__.py:3: forbidden dependency: requests"
    ]


@pytest.mark.parametrize("source", ["import requests", "from c2hunter_worker import analysis"])
def test_external_packages_are_forbidden_even_in_type_guards(tmp_path: Path, source: str) -> None:
    root = package(
        tmp_path,
        {"domain.py": f"from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    {source}\n"},
    )
    assert any("forbidden dependency" in error for error in checker().check_structure(root))


def test_negated_typing_guard_preserves_runtime_and_type_only_edges(tmp_path: Path) -> None:
    root = package(
        tmp_path,
        {
            "first.py": "from .second import Value",
            "second.py": (
                "from typing import TYPE_CHECKING\n"
                "if not TYPE_CHECKING:\n    import math\n"
                "else:\n    from .first import Value\n"
            ),
        },
    )
    assert checker().check_structure(root) == []


def test_rejects_ambiguous_module_and_package_names(tmp_path: Path) -> None:
    root = package(tmp_path, {"same.py": "", "same/__init__.py": ""})
    assert checker().check_structure(root) == ["duplicate module: c2hunter_analysis.same"]


def test_inventory_and_source_sizes_are_bounded(tmp_path: Path, monkeypatch) -> None:
    gate = checker()
    root = package(tmp_path, {"domain.py": "class Evidence: pass\n"})
    monkeypatch.setattr(gate, "MAX_SOURCE_BYTES", 8)
    assert gate.check_structure(root) == ["domain.py: source exceeds byte limit"]
    monkeypatch.setattr(gate, "MAX_MODULES", 1)
    assert gate.check_structure(root) == ["analysis source inventory exceeds module limit"]


def test_source_symlinks_are_not_read(tmp_path: Path) -> None:
    root = package(tmp_path, {})
    (root / "outside.py").symlink_to(tmp_path / "missing.py")
    assert checker().check_structure(root) == ["outside.py: source must be a regular file"]


def test_directory_symlinks_are_rejected_without_reading_targets(tmp_path: Path) -> None:
    root = package(tmp_path, {})
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "__init__.py").write_text("", encoding="utf-8")
    (outside / "leaf.py").write_text("import requests\n", encoding="utf-8")
    for name in ("z_family", "a_family"):
        (root / name).symlink_to(outside, target_is_directory=True)
    assert checker().check_structure(root) == [
        "a_family: source directory must not be a symlink",
        "z_family: source directory must not be a symlink",
    ]


@pytest.mark.parametrize("directory", [".", "family"])
def test_unreadable_directories_fail_inventory(tmp_path: Path, directory: str) -> None:
    if os.name == "nt" or os.geteuid() == 0:
        pytest.skip("Permission control requires an unprivileged POSIX process")
    root = package(tmp_path, {"family/__init__.py": "", "family/leaf.py": "import requests\n"})
    blocked = root / directory
    mode = blocked.stat().st_mode
    blocked.chmod(0)
    try:
        assert checker().check_structure(root) == [
            f"{directory}: cannot enumerate source directory"
        ]
    finally:
        blocked.chmod(mode)


@pytest.mark.parametrize("kind", ["symlink", "file", "missing"])
def test_invalid_inventory_root_has_a_diagnostic(tmp_path: Path, kind: str) -> None:
    root = tmp_path / "root"
    if kind == "symlink":
        root.symlink_to(
            package(tmp_path, {"leaf.py": "import requests\n"}), target_is_directory=True
        )
    elif kind == "file":
        root.write_text("", encoding="utf-8")
    expected = (
        ".: cannot inspect source path"
        if kind == "missing"
        else ".: source root must be a regular directory"
    )
    assert checker().check_structure(root) == [expected]


def test_inventory_surfaces_entry_inspection_errors(tmp_path: Path, monkeypatch) -> None:
    root = package(tmp_path, {"family/__init__.py": "", "family/leaf.py": "import requests\n"})
    lstat = Path.lstat

    def inspect(path):
        if path == root / "family":
            raise PermissionError("private operating-system detail")
        return lstat(path)

    monkeypatch.setattr(Path, "lstat", inspect)
    assert checker().check_structure(root) == ["family: cannot inspect source path"]


@pytest.mark.parametrize("entry_kind", ["files", "directories"])
def test_inventory_traversal_counts_non_source_entries(
    tmp_path: Path, monkeypatch, entry_kind: str
) -> None:
    gate = checker()
    root = package(tmp_path, {})
    if entry_kind == "files":
        for name in ("first.txt", "second.txt"):
            (root / name).write_text("ignored", encoding="utf-8")
    else:
        (root / "first" / "second").mkdir(parents=True)
    monkeypatch.setattr(gate, "MAX_INVENTORY_ENTRIES", 3, raising=False)
    assert gate.check_structure(root) == []
    monkeypatch.setattr(gate, "MAX_INVENTORY_ENTRIES", 2)
    assert gate.check_structure(root) == ["analysis source inventory exceeds entry limit"]


def test_cli_status_reflects_diagnostics(tmp_path: Path, capsys) -> None:
    gate = checker()
    root = package(tmp_path, {"domain.py": ""})
    assert gate.main(root) == 0
    assert "Analysis structure OK" in capsys.readouterr().out
    (root / "domain.py").write_text("import fastapi\n", encoding="utf-8")
    assert gate.main(root) == 1
    assert "forbidden dependency: fastapi" in capsys.readouterr().out


def test_current_analysis_package_obeys_structure_contract() -> None:
    assert checker().check_structure(ROOT / "analysis" / "src" / "c2hunter_analysis") == []


def test_canonical_lint_invokes_analysis_structure_gate() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    lint_recipe = makefile.split("\nlint:\n", 1)[1].split("\n\n", 1)[0]
    assert "\t$(VENV)/bin/python tools/check_analysis_structure.py\n" in lint_recipe + "\n"
