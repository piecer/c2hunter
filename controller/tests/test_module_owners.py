"""Keep the maintenance map's paths and named entry points executable."""

import ast
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
GUIDE = ROOT / "docs/maintainability.md"
SECTION = "## 검증 대상 모듈"
CONTROLLER = "controller/src/c2hunter_controller"
MERGE_COPY = re.compile(rf"{CONTROLLER}/app_(BASE|LOCAL|REMOTE|BACKUP)_[0-9]+\.py")


def maintained_sources(root):
    # Inventory the filesystem, not Git's index: include local additions and source archives.
    sources = set()
    for directory in (CONTROLLER, "tools"):
        for path in (root / directory).rglob("*.py"):
            name = path.relative_to(root).as_posix()
            if not MERGE_COPY.fullmatch(name):
                sources.add(name)
    return sources


def source_path(name):
    relative = Path(name)
    assert not relative.is_absolute() and ".." not in relative.parts, name
    assert relative.as_posix() == name and not MERGE_COPY.fullmatch(name), name
    path = ROOT / relative
    assert path.resolve() == path, name
    assert path.suffix == ".py" and path.is_file(), name
    return path


def definitions(name, *, tests=False):
    path = source_path(name)
    if tests:
        assert path.match("test_*.py"), name
    tree = ast.parse(path.read_bytes(), name)
    return {
        node.name
        for node in tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        or (not tests and isinstance(node, ast.ClassDef))
    }


def check_table(text):
    assert SECTION in text, "missing module contract table"
    main, table = text.split(SECTION)
    owners = main.split("## 변경 위치\n")[1].split("\n## ")[0]
    paths = re.findall(r"`([^`]+\.py)`", owners)
    assert paths
    for path in paths:
        source_path(path)
    rows = table.split("\n## ")[0].strip().splitlines()[2:]
    modules = set()
    for row in rows:
        fields = [field.strip() for field in row.split("|")]
        assert len(fields) == 7 and fields[0] == fields[-1] == "" and fields[1], row
        assert all(re.fullmatch(r"`[^`]+`", field) for field in fields[2:6]), row
        module, public, test, case = (field[1:-1] for field in fields[2:6])
        assert module not in modules, module
        assert public in definitions(module), public
        assert case.startswith("test_") and case in definitions(test, tests=True), case
        modules.add(module)
    baseline = json.loads((ROOT / "tools/maintainability_baseline.json").read_bytes())
    required = maintained_sources(ROOT) - baseline["lines"].keys()
    missing = sorted(required - modules)
    assert not missing, f"unregistered modules: {', '.join(missing)}"


def test_module_map_names_real_owners_and_contract_tests():
    check_table(GUIDE.read_text())


def test_local_inventory_excludes_only_controller_merge_copies(tmp_path):
    expected = {
        f"{CONTROLLER}/nested/new.py",
        f"{CONTROLLER}/app_LOCAL_new.py",
        "tools/app_BASE_2.py",
    }
    copies = {f"{CONTROLLER}/app_{kind}_1.py" for kind in ("BASE", "LOCAL", "REMOTE", "BACKUP")}
    for name in expected | copies:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    assert maintained_sources(tmp_path) == expected


@pytest.mark.parametrize(
    "module", [f"{CONTROLLER}/repository_backend.py", "tools/repository_contracts.py"]
)
def test_rejects_missing_owner_row(module):
    text = GUIDE.read_text()
    without_owner = "\n".join(line for line in text.splitlines() if f"`{module}`" not in line)
    with pytest.raises(AssertionError, match=re.escape(module)):
        check_table(without_owner)


@pytest.mark.parametrize(
    "target",
    [
        f"{CONTROLLER}/dashboard_api.py",
        "dashboard_router",
        "controller/tests/test_dashboard_router.py",
        "test_dashboard_registered_from_a_read_only_router",
    ],
)
def test_rejects_stale_path_symbol_or_test(target):
    stale = str(Path(target).with_stem("stale_name")) if target.endswith(".py") else "stale_name"
    with pytest.raises(AssertionError, match="stale_name"):
        check_table(GUIDE.read_text().replace(f"`{target}`", f"`{stale}`"))
