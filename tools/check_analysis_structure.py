"""Check analysis's static dependency direction without importing application code.

This is an architecture check, not a sandbox for custom detector scripts or a
replacement for Python's runtime import semantics and the project's type checks.
"""

from __future__ import annotations

import ast
import os
import stat
import sys
from collections.abc import Iterator
from pathlib import Path

PACKAGE = "c2hunter_analysis"
STDLIB = sys.stdlib_module_names | set(sys.builtin_module_names)
MAX_MODULES = 256
MAX_SOURCE_BYTES = 1024 * 1024
MAX_INVENTORY_ENTRIES = 4096
DETECTOR_IMPLEMENTATIONS = {
    f"{PACKAGE}.detector_beacons",
    f"{PACKAGE}._detector_common",
}


def _module_name(path: Path) -> str:
    parts = list(path.with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join([PACKAGE, *parts])


def _imports(tree: ast.Module) -> Iterator[tuple[ast.Import | ast.ImportFrom, bool]]:
    """Recognize conventional module-level typing guards, including aliases."""
    guards: set[str] = set()
    typing_names: set[str] = set()
    for node in tree.body:
        if (
            isinstance(node, ast.ImportFrom)
            and node.module == "typing"
            and not node.level
        ):
            guards.update(
                alias.asname or alias.name
                for alias in node.names
                if alias.name == "TYPE_CHECKING"
            )
        if isinstance(node, ast.Import):
            typing_names.update(
                alias.asname or alias.name
                for alias in node.names
                if alias.name == "typing"
            )

    def is_guard(node: ast.AST) -> bool:
        return (isinstance(node, ast.Name) and node.id in guards) or (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id in typing_names
            and node.attr == "TYPE_CHECKING"
        )

    def guard_value(node: ast.AST) -> bool | None:
        if is_guard(node):
            return False
        if (
            isinstance(node, ast.UnaryOp)
            and isinstance(node.op, ast.Not)
            and is_guard(node.operand)
        ):
            return True
        return None

    def walk(node: ast.AST, type_only: bool = False):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            yield node, type_only
        elif (
            isinstance(node, ast.If)
            and (runtime_value := guard_value(node.test)) is not None
        ):
            for child in node.body:
                yield from walk(child, type_only or not runtime_value)
            for child in node.orelse:
                yield from walk(child, type_only or runtime_value)
        else:
            for child in ast.iter_child_nodes(node):
                yield from walk(child, type_only)

    yield from walk(tree)


def _bound_names(tree: ast.Module) -> set[str]:
    """Names a package explicitly defines/re-exports; not dynamic attribute inference."""
    names: set[str] = set()
    pending = list(tree.body)
    while pending:
        node = pending.pop()
        if isinstance(node, ast.If):
            pending.extend([*node.body, *node.orelse])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            # Definitions bind their name here, but their bodies have a separate scope.
            names.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names.update(
                alias.asname or alias.name.split(".")[0] for alias in node.names
            )
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            names.update(
                child.id
                for child in ast.walk(node)
                if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store)
            )
    return names


def _targets(
    node: ast.Import | ast.ImportFrom,
    package: str,
    modules: set[str],
    exports: dict[str, set[str]],
) -> list[str]:
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    parts = package.split(".")
    if node.level:
        if node.level > len(parts):
            return ["<relative import outside analysis>"]
        base = ".".join(parts[: len(parts) - node.level + 1])
        base = ".".join(filter(None, (base, node.module)))
    else:
        base = node.module or ""
    targets = []
    for alias in node.names:
        child = f"{base}.{alias.name}"
        unresolved_package_member = (
            base in exports and alias.name != "*" and alias.name not in exports[base]
        )
        targets.append(child if child in modules or unresolved_package_member else base)
    return targets


def _cycles(graph: dict[str, set[str]]) -> list[str]:
    visited: set[str] = set()
    active: list[str] = []
    errors: list[str] = []

    def visit(name: str) -> None:
        if name in active:
            errors.append(
                "runtime import cycle: "
                + " -> ".join([*active[active.index(name) :], name])
            )
            return
        if name in visited:
            return
        visited.add(name)
        active.append(name)
        for target in sorted(graph[name]):
            visit(target)
        active.pop()

    for name in sorted(graph):
        visit(name)
    return errors


def _source_paths(root: Path) -> tuple[list[Path], list[str]]:
    """Enumerate a bounded tree without following links or suppressing I/O errors."""
    pending = [root]
    sources: list[Path] = []
    errors: list[str] = []
    entry_count = 0
    while pending:
        path = pending.pop()
        location = path.relative_to(root)
        try:
            mode = path.lstat().st_mode
        except OSError:
            errors.append(f"{location}: cannot inspect source path")
            continue
        if path == root and not stat.S_ISDIR(mode):
            errors.append(f"{location}: source root must be a regular directory")
        elif stat.S_ISLNK(mode):
            reason = (
                "source must be a regular file"
                if path.suffix == ".py"
                else "source directory must not be a symlink"
            )
            errors.append(f"{location}: {reason}")
        elif stat.S_ISDIR(mode):
            try:
                children = []
                with os.scandir(path) as entries:
                    for entry in entries:
                        entry_count += 1
                        if entry_count > MAX_INVENTORY_ENTRIES:
                            return [], ["analysis source inventory exceeds entry limit"]
                        children.append(path / entry.name)
                pending.extend(sorted(children, reverse=True))
            except OSError:
                errors.append(f"{location}: cannot enumerate source directory")
        elif path.suffix == ".py":
            sources.append(path)
            if len(sources) > MAX_MODULES:
                return [], ["analysis source inventory exceeds module limit"]
    return sources, sorted(errors)


def check_structure(root: Path) -> list[str]:
    """Return deterministic diagnostics for Python sources in the analysis package."""
    sources, errors = _source_paths(root)
    if errors:
        return errors
    paths: dict[str, Path] = {}
    for path in sources:
        name = _module_name(path.relative_to(root))
        if name in paths:
            return [f"duplicate module: {name}"]
        paths[name] = path

    if not paths:
        return ["analysis source inventory is empty"]
    graph: dict[str, set[str]] = {name: set() for name in paths}
    trees: dict[str, ast.Module] = {}
    for name, path in paths.items():
        if path.is_symlink() or not path.is_file():
            errors.append(f"{path.relative_to(root)}: source must be a regular file")
            continue
        try:
            with path.open("rb") as stream:
                source = stream.read(MAX_SOURCE_BYTES + 1)
            if len(source) > MAX_SOURCE_BYTES:
                errors.append(f"{path.relative_to(root)}: source exceeds byte limit")
                continue
            trees[name] = ast.parse(source, filename=str(path))
        except (OSError, SyntaxError, UnicodeError):
            errors.append(f"{path.relative_to(root)}: invalid Python source")
    exports = {
        name: _bound_names(tree)
        for name, tree in trees.items()
        if paths[name].name == "__init__.py"
    }
    modules = set(paths)
    for name, tree in trees.items():
        path = paths[name]
        package = name if path.name == "__init__.py" else name.rpartition(".")[0]
        for node, type_only in _imports(tree):
            location = f"{path.relative_to(root)}:{node.lineno}"
            for target in _targets(node, package, modules, exports):
                if target.split(".")[0] not in STDLIB | {PACKAGE}:
                    errors.append(f"{location}: forbidden dependency: {target}")
                elif target.split(".")[0] == PACKAGE:
                    if target not in modules:
                        errors.append(
                            f"{location}: unresolved internal module: {target}"
                        )
                    else:
                        if (
                            name in DETECTOR_IMPLEMENTATIONS
                            and target == f"{PACKAGE}.detectors"
                        ):
                            errors.append(
                                f"{location}: detector implementation imports facade: {target}"
                            )
                        if not type_only:
                            graph[name].add(target)
    return sorted(set([*errors, *_cycles(graph)]))


def main(root: Path | None = None) -> int:
    """Check the fixed product-source scope, including new unstaged Python modules."""
    package = (
        root
        if root is not None
        else Path(__file__).resolve().parents[1] / "analysis" / "src" / PACKAGE
    )
    errors = check_structure(package)
    if errors:
        print("Analysis structure violations:")
        for error in errors:
            print(f"  {error}")
        return 1
    print(
        "Analysis structure OK: standard-library-only dependencies, no runtime cycles."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
