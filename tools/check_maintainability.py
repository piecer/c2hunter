"""Compare Python debt with the actual Git base, never with a PR's proposed limits."""

import argparse
import ast
import io
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "0855558e4cb66ec1b57ae67a890008a03ece29d6"
BASELINE = "tools/maintainability_baseline.json"
SCOPE = ("controller/src/", "analysis/src/", "sensor/worker/src/", "tools/")
LOCAL_PYTHON = SCOPE + (
    "controller/tests/",
    "analysis/tests/",
    "sensor/worker/tests/",
    "web/tests/",
    "web/e2e/",
)
FACTORY = ("controller/src/c2hunter_controller/app.py", "create_app")
BACKUP = re.compile(
    r"controller/src/c2hunter_controller/app_(BASE|BACKUP|LOCAL|REMOTE)_\d+\.py"
)
FUNCTION = (ast.FunctionDef, ast.AsyncFunctionDef)


def decisions(node):
    if isinstance(node, (ast.If, ast.IfExp, ast.Assert)):
        return 1
    if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
        return 1 + bool(node.orelse)
    if isinstance(node, (ast.Try, ast.TryStar)):
        return len(node.handlers) + bool(node.orelse)
    if isinstance(node, ast.match_case):
        wildcard = (
            isinstance(node.pattern, ast.MatchAs) and node.pattern.pattern is None
        )
        return int(not wildcard or node.guard is not None)
    if isinstance(node, ast.BoolOp):
        return len(node.values) - 1
    if isinstance(node, ast.comprehension):
        return 1 + len(node.ifs)
    return 0


def branches(node):
    if isinstance(node, (*FUNCTION, ast.ClassDef)):
        return 0
    return decisions(node) + sum(
        branches(child) for child in ast.iter_child_nodes(node)
    )


def definitions(node, prefix="", nested=False):
    if isinstance(node, (*FUNCTION, ast.ClassDef)):
        prefix += node.name
        if isinstance(node, FUNCTION):
            yield prefix, node, nested
            nested = True
        prefix += "."
    for child in ast.iter_child_nodes(node):
        yield from definitions(child, prefix, nested)


def distribution(values):
    return [
        len(values),
        sum(10 < value <= 20 for value in values),
        sum(20 < value <= 40 for value in values),
        sum(value > 40 for value in values),
    ]


def measure(sources):
    functions = {}
    top, scores = [], []
    for path, source in sorted(sources.items()):
        if not path.startswith(SCOPE):
            continue
        entries = functions[path] = {}
        for name, node, nested in definitions(ast.parse(source, path)):
            if name in entries:
                raise ValueError(f"{path}:{node.lineno}: duplicate definition: {name}")
            if node.end_lineno is None:
                raise ValueError(f"{path}:{name}: incomplete AST")
            cc = 1 + sum(branches(stmt) for stmt in node.body)
            entries[name] = [cc, node.end_lineno - node.lineno + 1]
            scores.append(cc)
            if not nested:
                top.append(cc)
    if not functions:
        raise ValueError("empty Python source inventory")
    return {
        "version": 1,
        "scope": list(SCOPE),
        "lines": {path: len(data.splitlines()) for path, data in sources.items()},
        "functions": functions,
        "comparison": distribution(top),
        "all": distribution(scores),
    }


def flatten(report):
    return {
        (path, name): values
        for path, functions in report["functions"].items()
        for name, values in functions.items()
    }


class _OwnLogic(ast.NodeTransformer):
    """Nested definitions have their own complexity budget."""

    def visit(self, node):
        if isinstance(node, (*FUNCTION, ast.ClassDef)):
            node.body = []
            return node
        return super().visit(node)


def own_logic(node):
    start = int(ast.get_docstring(node) is not None)
    visitor = _OwnLogic()
    return tuple(ast.dump(visitor.visit(stmt)) for stmt in deepcopy(node.body[start:]))


def moved_bodies(sources, keys, fingerprint=ast.dump):
    """Move credit requires the complete AST; same-location edits compare logic only."""
    bodies = {}
    for path in {path for path, _ in keys}:
        for name, node, _ in definitions(ast.parse(sources[path], path)):
            if (path, name) in keys:
                bodies[path, name] = fingerprint(node)
    return bodies


def unchanged_debt_errors(before, after, old, new):
    keys = {
        key
        for key in old.keys() & new.keys()
        if old[key][0] == new[key][0] > 15 and before[key[0]] != after[key[0]]
    }
    original = moved_bodies(before, keys, own_logic)
    current = moved_bodies(after, keys, own_logic)
    for key in keys:
        if original[key] != current[key]:
            yield f"{key[0]}:{key[1]}: edited logic must reduce CC {new[key][0]}"


def function_errors(before, after, old, new):
    yield from unchanged_debt_errors(before, after, old, new)
    added = {k for k in new.keys() - old.keys() if new[k][0] > 15}
    if added:
        lost = Counter(moved_bodies(before, old.keys() - new.keys()).values())
        moves = moved_bodies(after, added)
        occurrences = Counter(moves.values())
        for key, body in moves.items():
            if lost[body] != 1 or occurrences[body] != 1:
                yield f"{key[0]}:{key[1]}: new CC {new[key][0]} > 15"
    for key in old.keys() & new.keys():
        if new[key][0] > old[key][0]:
            yield f"{key[0]}:{key[1]}: CC {old[key][0]} -> {new[key][0]}"
    if FACTORY in old:
        if FACTORY not in new:
            yield f"{FACTORY[0]} must still define create_app, not re-export it"
        elif new[FACTORY][1] > old[FACTORY][1]:
            yield f"create_app grew: {old[FACTORY][1]} -> {new[FACTORY][1]}"


def file_errors(old, new):
    for path, size in new.items():
        ceiling = max(3000, old.get(path, 0))
        if path not in old and path.startswith(SCOPE):
            ceiling = 1500
        if size > ceiling:
            yield f"{path}: {size} lines > {ceiling}"


def violations(before, after):
    base, current = measure(before), measure(after)
    return sorted(
        [
            *file_errors(base["lines"], current["lines"]),
            *function_errors(before, after, flatten(base), flatten(current)),
        ]
    )


def git(*args, data=None):
    executable = shutil.which("git")
    if not executable:
        raise ValueError("git required")
    return subprocess.run(  # noqa: S603 -- absolute Git, fixed commands and validated object IDs
        [executable, "--no-replace-objects", *args],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
        input=data,
    ).stdout


def revision_sources(revision):
    if not re.fullmatch("[a-f0-9]{40}", revision):
        raise ValueError("expected complete base SHA")
    files = {}
    for entry in git("ls-tree", "-rz", revision).split(b"\0"):
        if entry.endswith(b".py"):
            attrs, name = entry.split(b"\t", 1)
            mode, kind, oid = attrs.split()
            if mode not in {b"100644", b"100755"} or kind != b"blob":
                raise ValueError(f"not a regular file: {name!r}")
            files[name.decode()] = oid
    stream = io.BytesIO(
        git("cat-file", "--batch", data=b"\n".join(files.values()) + b"\n")
    )
    sources = {}
    for path, oid in files.items():
        actual, kind, size = stream.readline().split()
        data = stream.read(int(size))
        if actual != oid or kind != b"blob" or stream.read(1) != b"\n":
            raise ValueError(f"incomplete Git blob: {path}")
        sources[path] = data
    return sources


def working_sources():
    names = git("ls-files", "-z", "--", "*.py").decode().split("\0")
    new = git("ls-files", "-z", "--others", "--exclude-standard", "--", "*.py")
    names.extend(
        name
        for name in new.decode().split("\0")
        if name.startswith(LOCAL_PYTHON) and not BACKUP.fullmatch(name)
    )
    sources = {}
    for name in filter(None, names):
        path = ROOT / name
        if path.is_symlink() or path.resolve() != path:
            raise ValueError(f"linked source: {name}")
        if not path.exists():
            if os.environ.get("GITHUB_ACTIONS"):
                raise ValueError(f"missing source: {name}")
            continue  # unstaged deletion, like a staged deletion
        sources[name] = path.read_bytes()
    return sources


def branch_base(head, requested=""):
    # A new branch may contain several commits. HEAD^1 is not its fork point.
    bases = git("merge-base", "--all", "refs/remotes/origin/master", head).splitlines()
    if len(bases) != 1:
        raise ValueError("expected one comparison base with origin/master")
    fork = bases[0].decode()
    if fork != head:
        if requested and requested != fork:
            raise ValueError("comparison base must be the fork from origin/master")
        return fork
    # A manual run on master needs an explicit earlier anchor, not a self-diff.
    if not re.fullmatch("[a-f0-9]{40}", requested) or requested in {head, "0" * 40}:
        raise ValueError("missing distinct comparison base on master")
    if git("cat-file", "-t", requested).strip() != b"commit":
        raise ValueError("comparison base must identify a commit directly")
    git("merge-base", "--is-ancestor", requested, head)
    return requested


def base_revision():
    head = git("rev-parse", "HEAD").decode().strip()
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return head
    if os.environ.get("GITHUB_SHA") != head:
        raise ValueError("checkout does not match GITHUB_SHA")
    event = os.environ["GITHUB_EVENT_NAME"]
    payload = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    if event == "pull_request":
        base = payload["pull_request"]["base"]["sha"]
    elif event == "push":
        if payload["after"] != head:
            raise ValueError("checkout does not match push endpoint")
        base = payload["before"]
        if base == "0" * 40:
            return branch_base(head)
    elif event == "workflow_dispatch":
        return branch_base(head, payload.get("inputs", {}).get("comparison_base", ""))
    else:
        raise ValueError("missing reviewed comparison base")
    if not re.fullmatch("[a-f0-9]{40}", base) or base in {head, "0" * 40}:
        raise ValueError("invalid comparison base")
    return base


def encode(report):
    return (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()


def verify_baseline(actual, expected):
    if actual != expected:
        raise ValueError("historic baseline differs from its immutable Git source")


def original():
    return encode({"revision": ORIGIN, **measure(revision_sources(ORIGIN))})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--original", action="store_true", help="emit initial snapshot only"
    )
    args = parser.parse_args()
    if args.original:
        sys.stdout.buffer.write(original())
        return 0
    verify_baseline((ROOT / BASELINE).read_bytes(), original())
    revision = base_revision()
    before, current = revision_sources(revision), working_sources()
    errors = violations(before, current)
    report = measure(current)
    print(f"Base {revision}; functions / 11–20 / 21–40 / >40")
    print("Comparable:", report["comparison"], "including nested:", report["all"])
    for error in errors:
        print(error)
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
