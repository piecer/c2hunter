"""Check static Controller imports without executing application code.

This models explicit imports, qualified selections and conventional typing
guards, not dynamic imports or arbitrary Python name binding.
"""

from __future__ import annotations

import ast
import re
import subprocess
from collections.abc import Iterator
from importlib.util import resolve_name
from pathlib import Path
from typing import NamedTuple

if __package__:
    from . import check_analysis_structure as analysis
    from .check_tracked_elf import tracked_files
else:
    import check_analysis_structure as analysis
    from check_tracked_elf import tracked_files

PACKAGE = "c2hunter_controller"
ROOT = Path(__file__).resolve().parents[1] / "controller" / "src" / PACKAGE
MAX_SOURCE_BYTES = analysis.MAX_SOURCE_BYTES
MERGE_BACKUP = re.compile(r"app_(BACKUP|BASE|LOCAL|REMOTE)_[0-9]+\.py")
ASSEMBLY = {
    "app",
    "ai_worker",
    "pcap_export_worker",
    "pcap_offset_index_worker",
    "migrate",
    "c2_evaluation_publication",  # Opt-in offline, invocation-owned SQLite assembly only.
}
IMPLEMENTATIONS = {
    "MemoryRepository",
    "SQLiteRepository",
    "PostgresRepository",
    "MinioBlobStore",
}
# 0855558: one import per (module, lexical scope, concrete symbol), not a
# blanket waiver for other adapters in these API, store or setup modules.
LEGACY_SELECTIONS = {
    ("ai_investigation_evaluation", "evaluate_pair", "repositories.MemoryRepository"),
    ("auth_reconcile", "configured_reader", "production.PostgresRepository"),
    ("auth_reconcile", "configured_reader", "production.MinioBlobStore"),
}

# Directed edges on cycles at 0855558. Keep the full graph when checking for
# cycles: dropping old edges would hide a new return path through an old one.
# An existing function-only dependency may not become eager (including in a
# class body). No whole connected component is exempt.
LEGACY_EAGER = {
    ("_baseline_storage", "historical_generation"),
    ("_baseline_storage", "historical_read"),
    ("ai_analysis", "ai_feedback"),
    ("ai_analysis", "ai_gateway"),
    ("ai_analysis", "c2_diagnostics"),
    ("ai_analysis", "historical_evidence"),
    ("ai_artifacts", "ai_analysis"),
    ("ai_gateway", "ai_evaluation"),
    ("ai_gateway", "c2_diagnostics"),
    ("ai_investigation_evaluation", "ai_investigation_evaluation_report"),
    ("ai_investigation_evaluation_matrix", "ai_investigation_evaluation"),
    ("ai_job_investigation_http", "ai_investigation_http"),
    ("auth_store_jobs", "auth_store_audit"),
    ("historical_ai", "historical_evidence"),
    ("historical_ai_builder", "ai_analysis"),
    ("historical_ai_builder", "historical_ai"),
    ("historical_ai_builder", "historical_evidence"),
    ("historical_ai_descendants", "historical_ai_storage"),
    ("historical_ai_execution", "ai_analysis"),
    ("historical_ai_execution", "ai_artifacts"),
    ("historical_ai_execution", "ai_feedback"),
    ("historical_ai_execution", "ai_gateway"),
    ("historical_ai_execution", "c2_diagnostics"),
    ("historical_ai_execution", "historical_ai"),
    ("historical_ai_execution", "historical_ai_builder"),
    ("historical_ai_execution", "historical_ai_storage"),
    ("historical_ai_mutations", "historical_ai"),
    ("historical_ai_mutations", "historical_ai_storage"),
    ("historical_ai_sql", "historical_ai"),
    ("historical_ai_sql", "historical_ai_storage"),
    ("historical_ai_storage", "historical_ai"),
    ("historical_generation", "historical_read"),
    ("network_numeric_evidence", "network_ai"),
}
LEGACY_DEFERRED = {
    ("ai_analysis", "ai_artifacts"),
    ("ai_analysis", "historical_ai_execution"),
    ("ai_analysis", "historical_ai_storage"),
    ("ai_artifacts", "historical_ai_mutations"),
    ("ai_artifacts", "historical_ai_storage"),
    ("ai_evaluation", "ai_evaluation_pipeline"),
    ("ai_evaluation_pipeline", "ai_analysis"),
    ("ai_evaluation_pipeline", "ai_artifacts"),
    ("ai_evaluation_pipeline", "ai_evaluation"),
    ("ai_feedback", "historical_ai_mutations"),
    ("ai_feedback", "historical_ai_storage"),
    ("ai_gateway", "ai_analysis"),
    ("ai_investigation_evaluation", "ai_investigation_evaluation_matrix"),
    ("ai_investigation_evaluation_report", "ai_investigation_evaluation"),
    ("ai_investigation_http", "ai_job_investigation_http"),
    ("auth_store_audit", "auth_store_jobs"),
    ("c2_diagnostics", "ai_gateway"),
    ("c2_diagnostics", "historical_ai_storage"),
    ("historical_ai", "ai_analysis"),
    ("historical_ai_descendants", "ai_analysis"),
    ("historical_ai_descendants", "ai_artifacts"),
    ("historical_ai_descendants", "historical_ai_sql"),
    ("historical_ai_mutations", "historical_ai_descendants"),
    ("historical_ai_sql", "historical_ai_descendants"),
    ("historical_ai_storage", "historical_ai_descendants"),
    ("historical_evidence", "ai_analysis"),
    ("historical_read", "_baseline_storage"),
    ("network_ai", "network_numeric_evidence"),
}


class Edge(NamedTuple):
    source: str
    target: str
    member: str
    alias: str | None
    scope: str
    deferred: bool
    location: str
    binding: str


Symbol = tuple[str, str]  # (module, name)
Aliases = dict[Symbol, set[Symbol]]
Bindings = dict[str, set[Edge]]


def _inventory(root: Path) -> tuple[dict[str, Path], list[str]]:
    sources, errors = analysis._source_paths(root)
    if errors:
        return {}, [
            e.replace("analysis source inventory", "controller source inventory")
            for e in errors
        ]
    # Never open Git merge copies, but don't let a tracked file hide behind its name.
    copies = {p for p in sources if p.parent == root and MERGE_BACKUP.fullmatch(p.name)}
    if copies:
        try:
            copies.difference_update(tracked_files(root))
        except (OSError, RuntimeError, subprocess.CalledProcessError, UnicodeError):
            return {}, ["cannot determine tracked Controller merge copies"]
    paths: dict[str, Path] = {}
    for path in sources:
        if path in copies:
            continue
        relative = path.relative_to(root)
        module = (
            relative.parent if path.name == "__init__.py" else relative.with_suffix("")
        )
        name = ".".join((PACKAGE, *module.parts))
        if name in paths:
            return {}, [f"duplicate module: {name}"]
        paths[name] = relative
    if not paths:
        return {}, ["controller source inventory is empty"]
    return paths, []


def _parse_sources(
    root: Path, paths: dict[str, Path]
) -> tuple[dict[str, ast.Module], list[str]]:
    trees: dict[str, ast.Module] = {}
    errors = []
    for name, relative in paths.items():
        path = root / relative
        try:
            if path.is_symlink() or not path.is_file():
                errors.append(f"{relative}: source must be a regular file")
                continue
            with path.open("rb") as stream:
                source = stream.read(MAX_SOURCE_BYTES + 1)
            if len(source) > MAX_SOURCE_BYTES:
                errors.append(f"{relative}: source exceeds byte limit")
                continue
            trees[name] = ast.parse(source, filename=str(relative))
        except OSError:
            errors.append(f"{relative}: cannot read Python source")
        except (SyntaxError, UnicodeError, RecursionError):
            errors.append(f"{relative}: invalid Python source")
    return trees, sorted(errors)


def _dotted_name(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    return ".".join([node.id, *reversed(parts)])


def _typing_guards(tree: ast.Module) -> set[str]:
    """Match Analysis's module-level typing aliases for imports and uses alike."""
    guards = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "typing":
                    guards.add(f"{alias.asname or alias.name}.TYPE_CHECKING")
        elif (
            isinstance(node, ast.ImportFrom)
            and not node.level
            and node.module == "typing"
        ):
            for alias in node.names:
                if alias.name == "TYPE_CHECKING":
                    guards.add(alias.asname or alias.name)
    return guards


def _typing_branch(test: ast.expr, guards: set[str]) -> bool | None:
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return True if _dotted_name(test.operand) in guards else None
    return False if _dotted_name(test) in guards else None


def _scoped_nodes(tree: ast.Module) -> Iterator[tuple[ast.AST, str, bool, bool]]:
    guards = _typing_guards(tree)

    def visit(node: ast.AST, scope: str, deferred: bool, type_only: bool):
        if isinstance(
            node, (ast.Import, ast.ImportFrom, ast.Attribute, ast.Assign, ast.AnnAssign)
        ):
            yield node, scope, deferred, type_only
        if (
            isinstance(node, ast.If)
            and (runtime := _typing_branch(node.test, guards)) is not None
        ):
            for child in node.body:
                yield from visit(child, scope, deferred, type_only or not runtime)
            for child in node.orelse:
                yield from visit(child, scope, deferred, type_only or runtime)
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            scope = f"{scope}.{node.name}" if scope else node.name
            deferred = deferred or not isinstance(node, ast.ClassDef)
        for child in ast.iter_child_nodes(node):
            yield from visit(child, scope, deferred, type_only)

    yield from visit(tree, "", False, False)


def _from_base(node: ast.Import | ast.ImportFrom, package: str) -> str | None:
    if isinstance(node, ast.Import):
        return None
    return resolve_name("." * node.level + (node.module or ""), package)


def _runtime_edges(
    paths: dict[str, Path], trees: dict[str, ast.Module]
) -> tuple[list[Edge], list[str]]:
    modules = set(paths)
    exports = {
        name: analysis._bound_names(tree)
        for name, tree in trees.items()
        if paths[name].name == "__init__.py"
    }
    edges, errors = [], []
    for name, tree in trees.items():
        package = name if name in exports else name.rpartition(".")[0]
        for node, scope, deferred, type_only in _scoped_nodes(tree):
            if not isinstance(node, (ast.Import, ast.ImportFrom)):
                continue
            location = f"{paths[name]}:{node.lineno}"
            if isinstance(node, ast.ImportFrom) and node.level > len(
                package.split(".")
            ):
                errors.append(
                    f"{location}: unresolved internal module: outside Controller"
                )
                continue
            base = _from_base(node, package)
            targets = analysis._targets(node, package, modules, exports)
            for alias, target in zip(node.names, targets, strict=True):
                if target.partition(".")[0] != PACKAGE:
                    continue
                if target not in modules:
                    errors.append(f"{location}: unresolved internal module: {target}")
                elif not type_only:
                    edges.append(
                        _edge(name, target, base, alias, (scope, deferred), location)
                    )
    return edges, errors


def _edge(
    source: str,
    target: str,
    base: str | None,
    alias: ast.alias,
    scope: tuple[str, bool],
    location: str,
) -> Edge:
    # Only a target resolved to the `from` base selects a member. A real
    # child has its own target, even when it shares the base's name.
    local = target.removeprefix(f"{PACKAGE}.")
    member = alias.name if target == base else ""
    return Edge(
        source.removeprefix(f"{PACKAGE}."),
        local,
        member,
        alias.asname,
        *scope,
        location,
        alias.asname or alias.name,
    )


def _facade_reexport(tree: ast.Module) -> ast.expr | None:
    # production.py retains the public class identity; no other selection or
    # subsequent use of the adapter module is covered by this compatibility path.
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and _dotted_name(node.targets[0]) == "MinioBlobStore"
            and _dotted_name(node.value) == "_minio_blob_store.MinioBlobStore"
        ):
            return node.value
    return None


class _Assignment(NamedTuple):
    source: str
    value: str
    scope: str
    binding: str


def _module_imports(edges: list[Edge]) -> tuple[list[Edge], dict[Symbol, list[Edge]]]:
    """Seed direct modules; a named import can become a module via re-export."""
    imports: dict[Symbol, list[Edge]] = {}
    pending = []
    for edge in edges:
        if edge.source not in ASSEMBLY and _implementation_import(edge):
            continue  # The module import itself is already a violation.
        if edge.member:
            imports.setdefault((edge.target, edge.member), []).append(edge)
        elif edge.target != "app":
            pending.append(edge)
    return pending, imports


def _module_bindings(
    paths: dict[str, Path], edges: list[Edge], assignments: set[_Assignment]
) -> _Modules:
    """Close imports and assignments before resolving any selections."""
    modules = _Modules(paths, {})
    pending, imports = _module_imports(edges)
    readers: dict[Symbol, set[_Assignment]] = {}
    # Each binding grows only by distinct module references. Revisit an
    # assignment only when a name along its explicit receiver path changes.
    dirty = assignments.copy()
    while pending or dirty:
        if not pending:
            rule = dirty.pop()
            dependencies: set[Symbol] = set()
            for ref in modules.receivers(
                rule.source, rule.value, rule.scope, dependencies
            ):
                pending.append(ref._replace(binding=rule.binding, scope=rule.scope))
            for symbol in dependencies:
                readers.setdefault(symbol, set()).add(rule)
            continue
        edge = pending.pop()
        local = modules.bindings.setdefault(edge.source, {})
        bindings = local.setdefault(edge.binding, set())
        if edge in bindings:
            continue
        bindings.add(edge)
        symbol = (edge.source, edge.binding)
        dirty.update(readers.get(symbol, ()))
        if not edge.scope:
            for other in imports.get(symbol, ()):
                pending.append(other._replace(target=edge.target, member=""))
    return modules


class _Modules(NamedTuple):
    paths: dict[str, Path]
    bindings: dict[str, Bindings]

    def receivers(
        self,
        source: str,
        name: str,
        scope: str,
        dependencies: set[Symbol] | None = None,
    ) -> set[Edge]:
        def lookup(module: str, binding: str):
            if dependencies is not None:
                dependencies.add((module, binding))
            return self.bindings.get(module, {}).get(binding, ())

        def visible(binding: str) -> set[Edge]:
            return {
                edge
                for edge in lookup(source, binding)
                if not edge.scope or f"{scope}.".startswith(f"{edge.scope}.")
            }

        root, *members = name.split(".")
        prefix = root
        roots = candidates = visible(root)
        for member in members:
            prefix = f"{prefix}.{member}"
            # An absolute import can bind a fully qualified receiver directly.
            found = visible(prefix)
            module = prefix.partition(".")[2]
            if f"{PACKAGE}.{module}" in self.paths:
                found.update(
                    edge._replace(target=module)
                    for edge in roots
                    if edge.target == PACKAGE
                )
            found.update(
                edge._replace(target=ref.target)
                for edge in candidates
                for ref in lookup(edge.target, member)
                if not ref.scope
            )
            candidates = found
        return candidates


def _alias_values(node: ast.expr | None) -> Iterator[str]:
    if isinstance(node, ast.IfExp):
        yield from _alias_values(node.body)
        yield from _alias_values(node.orelse)
    elif node is not None and (name := _dotted_name(node)):
        yield name


def _assignments(
    trees: dict[str, ast.Module], edges: list[Edge]
) -> tuple[set[_Assignment], Aliases]:
    sources = {edge.source for edge in edges}
    assignments = set()
    for name, tree in trees.items():
        source = name.removeprefix(f"{PACKAGE}.")
        if source not in sources:
            continue
        for node, scope, _, type_only in _scoped_nodes(tree):
            if type_only or not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    for value in _alias_values(node.value):
                        assignments.add(_Assignment(source, value, scope, target.id))

    # Assembly can also export a class alias without importing a whole module.
    aliases: Aliases = {}
    for source, value, scope, binding in assignments:
        if not scope:
            aliases.setdefault((source, value), set()).add((source, binding))
    return assignments, aliases


def _qualified_uses(
    paths: dict[str, Path], trees: dict[str, ast.Module], edges: list[Edge]
) -> tuple[list[Edge], Aliases]:
    """Model attribute loads for direction checks, not as new import-cycle edges."""
    uses = []
    assignments, aliases = _assignments(trees, edges)
    modules = _module_bindings(paths, edges, assignments)
    for source in modules.bindings:
        name = PACKAGE if source == PACKAGE else f"{PACKAGE}.{source}"
        facade = _facade_reexport(trees[name]) if source == "production" else None
        for node, scope, deferred, type_only in _scoped_nodes(trees[name]):
            if type_only:
                continue
            if not isinstance(node, ast.Attribute) or not isinstance(
                node.ctx, ast.Load
            ):
                continue
            receiver = _dotted_name(node.value)
            for edge in modules.receivers(source, receiver, scope):
                if node is facade and edge.target == "minio_blob_store":
                    continue
                uses.append(
                    edge._replace(
                        member=node.attr,
                        binding=f"{receiver}.{node.attr}",
                        scope=scope,
                        deferred=deferred,
                        location=f"{paths[name]}:{node.lineno}",
                    )
                )
    return uses, aliases


def _implementation_import(edge: Edge) -> bool:
    return (
        edge.target == "production"
        or edge.member in IMPLEMENTATIONS
        or (edge.target == "repositories" and edge.member in {"", "*"})
        or (edge.target == "minio_blob_store" and edge.member == "*")
    )


def _implementation_exports(edges: list[Edge], aliases: Aliases) -> set[Symbol]:
    """Follow explicit re-exports to a fixed point, including conditional aliases."""
    pending = []
    for edge in edges:
        if edge.scope:
            continue
        binding = (edge.source, edge.binding)
        if not edge.member and not edge.alias:
            # Keep the existing whole-module export policy even when an
            # unaliased absolute import has a fully qualified receiver.
            binding = (edge.source, edge.target)
        aliases.setdefault((edge.target, edge.member), set()).add(binding)
        if _implementation_import(edge):
            pending.append(binding)

    exports = set()
    while pending:
        symbol = pending.pop()
        if symbol in exports:
            continue
        exports.add(symbol)
        pending.extend(aliases.get(symbol, ()))
        module, name = symbol
        if "." not in name:
            exports.add((module, "*"))
    return exports


def _direction_errors(edges: list[Edge], aliases: Aliases) -> list[str]:
    remaining = LEGACY_SELECTIONS.copy()
    exports = _implementation_exports(edges, aliases)
    errors = []
    for edge in edges:
        if edge.target == "app":
            errors.append(f"{edge.location}: forbidden runtime import: {PACKAGE}.app")
            continue
        if edge.source in ASSEMBLY:
            continue
        if (
            not _implementation_import(edge)
            and (edge.target, edge.member) not in exports
        ):
            continue
        symbol = f"{edge.target}.{edge.member}" if edge.member else edge.target
        key = (edge.source, edge.scope, symbol)
        if (
            key in remaining
            and edge.alias is None
            and edge.deferred == bool(edge.scope)
        ):
            remaining.remove(key)
        else:
            errors.append(
                f"{edge.location}: forbidden implementation import: {PACKAGE}.{symbol}"
            )
    return errors


def _initializer_edges(edges: list[Edge], paths: dict[str, Path]) -> Iterator[Edge]:
    """Importing a descendant runs external package initializers, without binding them."""
    packages = {
        name.removeprefix(f"{PACKAGE}.")
        for name, path in paths.items()
        if path.name == "__init__.py"
    }
    for edge in edges:
        parent = edge.target.rpartition(".")[0]
        while parent:
            if edge.source == parent or edge.source.startswith(f"{parent}."):
                break  # The importing module is already inside this package.
            if parent in packages:
                yield edge._replace(target=parent)
            parent = parent.rpartition(".")[0]


def _cyclic_edges(edges: list[Edge]) -> set[tuple[str, str]]:
    """u -> v is cyclic iff v reaches u. DFS back-edges alone miss chords."""
    graph: dict[str, set[str]] = {}
    for edge in edges:
        graph.setdefault(edge.source, set()).add(edge.target)
    cyclic = set()
    for start in graph:
        pending = [start]
        seen = {start}
        while pending:
            node = pending.pop()
            targets = graph.get(node, set())
            if start in targets:
                cyclic.add((node, start))
            pending.extend(targets - seen)
            seen.update(targets)
    return cyclic


def _cycle_errors(edges: list[Edge]) -> list[str]:
    cyclic = _cyclic_edges(edges)
    errors = []
    for edge in edges:
        pair = (edge.source, edge.target)
        if pair not in cyclic or pair in LEGACY_EAGER:
            continue
        if edge.deferred and pair in LEGACY_DEFERRED:
            continue
        errors.append(
            f"{edge.location}: new runtime import cycle edge: {edge.source} -> {edge.target}"
        )
    return errors


def check_structure(root: Path) -> list[str]:
    paths, errors = _inventory(root)
    if errors:
        return errors
    trees, errors = _parse_sources(root, paths)
    if errors:
        return errors
    if not any(tree.body for tree in trees.values()):
        return ["controller source inventory is empty"]
    edges, errors = _runtime_edges(paths, trees)
    uses, aliases = _qualified_uses(paths, trees, edges)
    errors.extend(_direction_errors([*edges, *uses], aliases))
    errors.extend(_cycle_errors([*edges, *_initializer_edges(edges, paths)]))
    return sorted(set(errors))


def main(root: Path = ROOT) -> int:
    errors = check_structure(root)
    if errors:
        print("Controller structure violations:")
        for error in errors:
            print(f"  {error}")
        return 1
    print("Controller structure OK: no new runtime direction violations or cycles.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
