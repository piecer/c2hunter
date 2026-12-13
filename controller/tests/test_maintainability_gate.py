"""Conformance cases for the Python complexity ratchet (no product imports)."""

import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/check_maintainability.py"
APP = "controller/src/c2hunter_controller/app.py"


@pytest.fixture
def gate():
    assert SCRIPT.exists(), "missing Python ratchet"
    spec = importlib.util.spec_from_file_location("gate", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def function(cc: int, name: str = "compute") -> bytes:
    return (f"def {name}(x):\n    return " + " and ".join(["x"] * cc) + "\n").encode()


def test_existing_metrics_are_reproducible(gate):
    raw = (ROOT / "tools/maintainability_baseline.json").read_bytes()
    snapshot = json.loads(raw)
    assert snapshot["revision"] == "0855558e4cb66ec1b57ae67a890008a03ece29d6"
    assert snapshot["comparison"] == [3062, 246, 128, 43]
    assert snapshot["all"] == [3449, 274, 137, 47]
    assert snapshot["lines"][APP] == 5617
    assert snapshot["functions"][APP]["create_app"] == [55, 5164]
    assert raw == gate.encode(snapshot)


def test_nested_async_decisions_are_counted_once(gate):
    data = b"""class Outer:
    async def check(self, xs):
        def local(x):
            return [t for t in x if t and t > 0]
        if xs:
            return local(xs)
        return []
"""
    observed = gate.measure({APP: data})
    assert observed["functions"][APP] == {"Outer.check": [2, 6], "Outer.check.local": [4, 2]}
    assert observed["comparison"][0] == 1 and observed["all"][0] == 2


def test_no_growth_including_closures_and_new_functions(gate):
    before = {APP: function(32)}
    assert not gate.violations(before, {APP: function(31) + function(15, "other")})
    assert gate.violations(before, {APP: function(33)})
    assert gate.violations(before, {APP: function(32) + function(16, "other")})
    assert gate.violations({APP: function(1)}, {APP: function(2)})
    nested = b"def parent():\n    def inner():\n        return " + b" and ".join([b"a"] * 16)
    assert gate.violations(before, {APP: nested})


def test_changed_logic_must_reduce_existing_debt(gate):
    debt = function(16)
    changed = debt.replace(b"return x", b"return not x")
    errors = gate.violations({APP: debt}, {APP: changed})
    assert len(errors) == 1 and "compute" in errors[0] and "16" in errors[0]
    assert not gate.violations({APP: debt}, {APP: function(15)})
    assert not gate.violations({APP: function(15)}, {APP: function(15).replace(b"x", b"y")})
    docs = debt.replace(b"    return", b'    "Updated description"\n    # comment\n    return')
    assert not gate.violations({APP: debt}, {APP: docs})


def test_nested_debt_is_charged_only_to_the_function_that_changed(gate):
    def outer(nested):
        inner = b"\n".join(b"    " + line for line in nested.splitlines())
        return function(17, "outer").replace(b"    return", inner + b"\n    return")

    before = {APP: outer(function(16))}
    edited = outer(function(16).replace(b"return x", b"return not x"))
    errors = gate.violations(before, {APP: edited})
    assert len(errors) == 1 and "outer.compute" in errors[0]
    assert not gate.violations(before, {APP: outer(function(15))})


def test_only_one_unmodified_move_can_inherit_debt(gate):
    before = {APP: function(19)}
    new = "controller/src/read.py"
    assert not gate.violations(before, {new: function(19)})
    assert gate.violations(before, {new: function(19).replace(b"return x", b"return y")})
    assert gate.violations(before, {new: function(19), APP: function(19)})
    assert gate.violations(before, {new: function(19), "tools/b.py": function(19)})
    assert not gate.violations(before, {new: b"pass"})


def test_giant_file_and_factory_ratchets(gate):
    old = b"#\n" * 3100
    assert not gate.violations({APP: old}, {APP: old})
    assert gate.violations({APP: old}, {APP: old + b"\n"})
    assert gate.violations({APP: b""}, {APP: b"#\n" * 3001})
    assert gate.violations({APP: b""}, {APP: b"", "analysis/src/new.py": b"#\n" * 1501})
    assert gate.violations({APP: b""}, {APP: b"", "controller/tests/x.py": b"#\n" * 3001})
    definition = function(1, "create_app")
    assert gate.violations({APP: definition}, {APP: definition + b"    pass\n"})


@pytest.mark.parametrize("target", ["create_app", "build"])
def test_factory_reexport_cannot_remove_its_budget(gate, target):
    before = {APP: function(1, "create_app")}
    after = {
        APP: f"from .factory import {target} as create_app\n".encode(),
        APP.replace("app.py", "factory.py"): function(1, target) + b"    pass\n",
    }
    assert any("create_app" in error for error in gate.violations(before, after))


@pytest.fixture
def history(gate, tmp_path, monkeypatch):
    from tests.test_ci_change_plan import Repository

    repo = Repository(tmp_path)
    repo.write(APP, function(1, "create_app"))
    repo.base = repo.commit()
    repo.git("update-ref", "refs/remotes/origin/master", repo.base)
    repo.write(APP, function(1, "create_app") + b"    pass\n")
    repo.commit()
    repo.write("backend.txt", b"unrelated last commit\n")
    head = repo.commit()
    monkeypatch.setattr(gate, "ROOT", repo.root)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_SHA", head)
    monkeypatch.setenv("GITHUB_EVENT_PATH", repo.env["GITHUB_EVENT_PATH"])
    return repo


def test_local_inventory_keeps_new_tests_in_file_budget(gate, history, monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS")
    paths = [
        "controller/tests/test_extra.py",
        "analysis/tests/test_extra.py",
        "sensor/worker/tests/test_extra.py",
        "web/tests/extra.py",
        "web/e2e/extra.py",
    ]
    for path in paths:
        history.write(path, b"#\n" * 3001)
    history.write(APP.replace("app.py", "app_LOCAL_42.py"), b"not Python!")
    history.write("unrelated/scratch.py", b"not Python!")
    before = gate.revision_sources(history.git("rev-parse", "HEAD"))
    current = gate.working_sources()
    assert current.keys() == before.keys() | set(paths)
    assert gate.violations(before, current) == sorted(f"{p}: 3001 lines > 3000" for p in paths)


@pytest.mark.parametrize("event", ["push", "workflow_dispatch", "pull_request", "new-push"])
def test_ci_comparison_includes_earlier_commits(gate, history, monkeypatch, event):
    head = history.git("rev-parse", "HEAD")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push" if event == "new-push" else event)
    if event == "pull_request":
        history.event({"pull_request": {"base": {"sha": history.base}}})
    elif event != "workflow_dispatch":
        history.push("0" * 40 if event == "new-push" else history.base)
    assert gate.base_revision() == history.base
    assert gate.violations(gate.revision_sources(gate.base_revision()), gate.revision_sources(head))


def test_manual_comparison_requires_distinct_reviewed_base(gate, history, monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
    head = history.git("rev-parse", "HEAD")
    history.event({"inputs": {"comparison_base": history.git("rev-parse", "HEAD^1")}})
    with pytest.raises(ValueError, match="base"):
        gate.base_revision()  # not on the reviewed branch
    history.git("update-ref", "refs/remotes/origin/master", head)
    for base in ("", "HEAD^1", "0" * 40, head):
        history.event({"inputs": {"comparison_base": base}})
        with pytest.raises(ValueError, match="base"):
            gate.base_revision()
    history.event({"inputs": {"comparison_base": history.base}})
    assert gate.base_revision() == history.base


def test_manual_base_cannot_disguise_head_as_an_annotated_tag(gate, history, monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
    history.git("update-ref", "refs/remotes/origin/master", "HEAD")
    history.git("tag", "-a", "current", "-m", "current")
    history.event({"inputs": {"comparison_base": history.git("rev-parse", "refs/tags/current")}})
    with pytest.raises(ValueError, match="base"):
        gate.base_revision()


def test_new_push_cannot_fall_back_to_parent(gate, history, monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    history.push("0" * 40)
    history.git("update-ref", "-d", "refs/remotes/origin/master")
    with pytest.raises(subprocess.CalledProcessError):
        gate.base_revision()


def test_ci_rejects_mismatched_checkout_and_self_comparison(gate, history, monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    head = history.git("rev-parse", "HEAD")
    for before, after in ((head, head), (history.base, history.base)):
        history.event({"before": before, "after": after})
        with pytest.raises(ValueError, match="base|checkout"):
            gate.base_revision()
    history.push()
    monkeypatch.setenv("GITHUB_SHA", history.base)
    with pytest.raises(ValueError, match="checkout"):
        gate.base_revision()


def test_manual_comparison_has_a_workflow_input():
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    assert "  workflow_dispatch:\n    inputs:\n      comparison_base:\n" in workflow


def test_baseline_rejects_overwrite_and_invalid_input(gate):
    with pytest.raises(ValueError, match="baseline"):
        gate.verify_baseline(b"{}", b'{"version": 2}')
    with pytest.raises(ValueError, match="empty"):
        gate.measure({})
    with pytest.raises(SyntaxError):
        gate.measure({APP: b"def broken("})
    with pytest.raises(ValueError, match="duplicate"):
        gate.measure({APP: function(1) * 2})


def test_make_enforces_ratchet_and_controller_structure():
    recipe = (ROOT / "Makefile").read_text().split("\nlint:\n", 1)[1].split("\n\n", 1)[0]
    for name in ["check_maintainability", "check_analysis_structure", "check_controller_structure"]:
        assert f"\t$(VENV)/bin/python tools/{name}.py" in recipe.splitlines()
