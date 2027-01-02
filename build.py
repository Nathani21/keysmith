"""Build the shipped scanner scripts in skill/scripts/ from the modules in src/.

Agensi runs each skill script alone from a temporary file, so a shipped script
cannot import anything. The readable source lives in src/ as normal modules;
this build joins the modules each script needs into one self-contained file.

    python build.py           write skill/scripts/scan_*.py
    python build.py --check   exit 1 if any shipped script is out of date (CI)

Rules for src/: imports go at the top of each module (they are collected and
merged here), only the standard library and other src/ modules may be
imported, and top-level names must be unique across the modules of a script.
"""

from __future__ import annotations

import argparse
import ast
import io
import re
import sys
import tokenize
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
OUT = ROOT / "skill" / "scripts"

# Agensi's review guideline for one script.
MAX_SCRIPT_BYTES = 20_000

# Each shipped script: the languages it reads, a one-line description and the
# src/ modules it is made of, in order. A rule module goes in every script
# whose language it handles. When a script nears MAX_SCRIPT_BYTES, split its
# rules over a second script here (as with scan_python_2.py).
TARGETS = {
    "scan_python.py": {
        "languages": ["python"],
        "describes": "Python",
        "modules": ["core", "python_tree", "words", "names", "python_helpers", "ks001_python"],
    },
    "scan_python_2.py": {
        "languages": ["python"],
        "describes": "Python",
        "modules": ["core", "python_tree", "words", "names", "secret_names", "ks002_python"],
    },
    "scan_python_3.py": {
        "languages": ["python"],
        "describes": "Python",
        "modules": ["core", "python_tree", "python_imports", "python_values", "skipped_paths", "rsa_problems", "ks003_python", "ks010_python"],
    },
    "scan_python_4.py": {
        "languages": ["python"],
        "describes": "Python",
        "modules": ["core", "python_tree", "python_imports", "ks004_python"],
    },
    "scan_python_5.py": {
        "languages": ["python"],
        "describes": "Python",
        "modules": ["core", "python_tree", "python_imports", "words", "skipped_paths", "secret_lines", "secret_text", "ks005_python"],
    },
    "scan_python_6.py": {
        "languages": ["python"],
        "describes": "Python",
        "modules": [
            "core", "python_tree", "python_imports", "words", "skipped_paths", "compared_names", "ks006_python",
        ],
    },
    "scan_python_7.py": {
        "languages": ["python"],
        "describes": "Python",
        "modules": ["core", "python_tree", "python_imports", "python_values", "skipped_paths", "kdf_costs", "ks007_python"],
    },
    "scan_python_8.py": {
        "languages": ["python"],
        "describes": "Python",
        "modules": ["core", "python_tree", "python_imports", "python_values", "skipped_paths", "ks008_python"],
    },
    "scan_python_9.py": {
        "languages": ["python"],
        "describes": "Python",
        "modules": ["core", "python_tree", "python_imports", "python_values", "python_scopes", "skipped_paths", "ks009_python"],
    },
    "scan_js.py": {
        "languages": ["javascript", "typescript"],
        "describes": "JavaScript and TypeScript",
        "modules": ["core", "words", "names", "js_helpers", "js_mask", "js_scopes", "ks001_js", "ks003_js"],
    },
    "scan_js_2.py": {
        "languages": ["javascript", "typescript"],
        "describes": "JavaScript and TypeScript",
        "modules": ["core", "words", "names", "js_helpers", "js_mask", "secret_names", "ks002_js"],
    },
    "scan_js_3.py": {
        "languages": ["javascript", "typescript"],
        "describes": "JavaScript and TypeScript",
        "modules": ["core", "words", "js_helpers", "js_mask", "ks004_js"],
    },
    "scan_js_4.py": {
        "languages": ["javascript", "typescript"],
        "describes": "JavaScript and TypeScript",
        "modules": ["core", "words", "js_mask", "skipped_paths", "secret_lines", "secret_text", "ks005_js"],
    },
    "scan_js_5.py": {
        "languages": ["javascript", "typescript"],
        "describes": "JavaScript and TypeScript",
        "modules": ["core", "words", "js_mask", "skipped_paths", "compared_names", "ks006_js"],
    },
    "scan_js_6.py": {
        "languages": ["javascript", "typescript"],
        "describes": "JavaScript and TypeScript",
        "modules": ["core", "js_mask", "js_values", "skipped_paths", "kdf_costs", "ks007_js"],
    },
    "scan_js_7.py": {
        "languages": ["javascript", "typescript"],
        "describes": "JavaScript and TypeScript",
        "modules": ["core", "js_mask", "skipped_paths", "ks008_js"],
    },
    "scan_js_8.py": {
        "languages": ["javascript", "typescript"],
        "describes": "JavaScript and TypeScript",
        "modules": ["core", "js_mask", "js_values", "skipped_paths", "ks009_js"],
    },
    "scan_js_9.py": {
        "languages": ["javascript", "typescript"],
        "describes": "JavaScript and TypeScript",
        "modules": ["core", "js_mask", "js_values", "js_scopes", "skipped_paths", "rsa_problems", "ks010_js"],
    },
    "scan_secrets.py": {
        "languages": ["python", "javascript", "typescript"],
        "describes": "Python, JavaScript and TypeScript",
        "modules": ["core", "skipped_paths", "secret_lines", "ks005_known"],
    },
}

HEADER = '''#!/usr/bin/env python3
"""keysmith {script}: finds cryptography mistakes in {describes} code.

GENERATED by build.py from src/, which has the full docs: edit that instead. Standard library only.

Usage:
    python {script} <path> [--format text|json]

Exit codes: 0 no findings, 1 findings, 2 could not run (bad path or arguments)
"""

from __future__ import annotations
'''

FOOTER = '''


# ---- set by build.py ----

SCRIPT_NAME = "{script}"
ACTIVE_LANGUAGES = frozenset({{{languages}}})


if __name__ == "__main__":
    sys.exit(main())
'''


class BuildError(Exception):
    """A src/ module breaks one of the rules in this file's docstring."""


def split_module(name: str) -> tuple:
    """Return (plain imports, from-imports, body) of src/<name>.py.

    The body is the module's source without its docstrings, its top-level
    imports and its comments; the rest is kept as written.
    """
    path = SRC / f"{name}.py"
    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text)
    drop = set()
    plain, froms = set(), {}
    for node in tree.body:
        start, end = node.lineno, node.end_lineno
        is_docstring = (
            node is tree.body[0]
            and isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        )
        if isinstance(node, ast.Import):
            for alias in node.names:
                check_stdlib(alias.name, path)
                plain.add(f"import {alias.name}" + (f" as {alias.asname}" if alias.asname else ""))
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module == "__future__":
                pass
            elif (SRC / f"{module}.py").is_file():
                # another src/ module: its names are already in the script, so
                # an alias would leave the new name undefined
                for alias in node.names:
                    if alias.asname:
                        raise BuildError(
                            f"{path.name}: 'from {module} import {alias.name} as {alias.asname}': "
                            "import src/ names without 'as'"
                        )
            else:
                check_stdlib(module, path)
                for alias in node.names:
                    item = alias.name + (f" as {alias.asname}" if alias.asname else "")
                    froms.setdefault(module, set()).add(item)
        elif not is_docstring:
            continue
        drop.update(range(start, end + 1))
    for node in ast.walk(tree):
        # function and class docstrings stay in src/: they take about 2 KB of each script's 20
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and len(node.body) > 1 and ast.get_docstring(node):
            if node.body[0].lineno > node.lineno and node.body[1].lineno > node.body[0].end_lineno:
                drop.update(range(node.body[0].lineno, node.body[0].end_lineno + 1))
    source = text.splitlines()
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        if token.type == tokenize.COMMENT:  # so do comments
            row, column = token.start
            source[row - 1] = source[row - 1][:column].rstrip()
            if not source[row - 1]:
                drop.add(row)
    lines = [line for number, line in enumerate(source, 1) if number not in drop]
    return plain, froms, "\n".join(lines).strip("\n")


def check_stdlib(module: str, path: Path) -> None:
    top = module.split(".")[0]
    if top not in sys.stdlib_module_names:
        raise BuildError(f"{path.name} imports {module!r}, which is not in the standard library")


def build_script(script: str, target: dict) -> str:
    """The full text of one shipped script."""
    plain, froms, bodies = set(), {}, []
    for name in target["modules"]:
        module_plain, module_froms, body = split_module(name)
        plain |= module_plain
        for module, items in module_froms.items():
            froms.setdefault(module, set()).update(items)
        bodies.append(f"# src/{name}.py\n{body}")
    check_unique_names(script, target["modules"])
    imports = sorted(plain) + [
        f"from {module} import {', '.join(sorted(items))}" for module, items in sorted(froms.items())
    ]
    text = (
        HEADER.format(script=script, describes=target["describes"])
        + "\n"
        + "\n".join(imports)
        + "\n\n\n"
        + "\n\n\n".join(bodies)
        + FOOTER.format(script=script, languages=", ".join(f'"{l}"' for l in target["languages"]))
    )
    text = "\n".join(line.rstrip() for line in text.splitlines()) + "\n"
    return re.sub(r"\n{3,}", "\n\n", text)  # one blank line is enough: every byte counts towards the limit


def check_unique_names(script: str, modules: list) -> None:
    """Two modules binding the same top-level name would silently clash in one
    script. The same import in two modules (both `import re`) is fine."""
    seen = {}  # name -> every (module, what binds it) so far
    for name in modules:
        tree = ast.parse((SRC / f"{name}.py").read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.NamedExpr):
                # `:=` can bind module names from inside any expression; simplest to forbid it
                raise BuildError(f"src/{name}.py line {node.lineno}: ':=' is not allowed in src/")
        for node in tree.body:
            bindings = []
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                bindings = [(node.name, "definition")]
            elif isinstance(node, ast.Assign):
                bindings = [(n, "definition") for n in bound_names(node.targets)]
            elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
                bindings = [(n, "definition") for n in bound_names([node.target])]
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    # `import os.path` binds the package os; `import os.path as p` binds os.path
                    local = alias.asname or alias.name.split(".")[0]
                    bound = alias.name if alias.asname else alias.name.split(".")[0]
                    bindings.append((local, f"binds {bound}"))
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if module == "__future__" or (SRC / f"{module}.py").is_file():
                    continue  # src/ imports name objects that another module defines
                for alias in node.names:
                    # `from os import path` binds os.path, like `import os.path as path`
                    bindings.append((alias.asname or alias.name, f"binds {module}.{alias.name}"))
            elif not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)):
                # if/try/for/with at top level could bind names this check cannot see
                raise BuildError(
                    f"src/{name}.py line {node.lineno}: only imports, definitions and plain "
                    "assignments are allowed at module level"
                )
            for item, what in bindings:
                for other, other_what in seen.get(item, []):
                    same_import = what == other_what and what != "definition"
                    if other != name and not same_import:
                        raise BuildError(f"{script}: {item!r} is defined in both {other} and {name}")
                seen.setdefault(item, []).append((name, what))


def bound_names(targets: list) -> list:
    """Names bound by assignment targets, including x, y = ... and [a, *b] = ..."""
    names, stack = [], list(targets)
    while stack:
        target = stack.pop()
        if isinstance(target, ast.Name):
            names.append(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            stack.extend(target.elts)
        elif isinstance(target, ast.Starred):
            stack.append(target.value)
    return names


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if a shipped script is out of date")
    args = parser.parse_args(argv)
    stale, too_big = [], []
    for script, target in TARGETS.items():
        text = build_script(script, target)
        path = OUT / script
        if len(text.encode("utf-8")) > MAX_SCRIPT_BYTES:
            too_big.append(f"{script}: {len(text.encode('utf-8'))} bytes")
        if args.check:
            raw = path.read_bytes() if path.exists() else None
            if raw is not None and len(raw) > MAX_SCRIPT_BYTES:
                # CRLF line endings make the file on disk bigger than the build
                too_big.append(f"{script} on disk: {len(raw)} bytes")
            current = raw.decode("utf-8").replace("\r\n", "\n") if raw is not None else None
            if current != text:
                stale.append(script)
        else:
            path.write_bytes(text.encode("utf-8"))
            print(f"wrote {path.relative_to(ROOT).as_posix()} ({len(text.encode('utf-8'))} bytes)")
    expected = set(TARGETS)
    extra = sorted(p.name for p in OUT.glob("scan*.py") if p.name not in expected)
    for message in too_big:
        print(f"over {MAX_SCRIPT_BYTES} bytes: {message}", file=sys.stderr)
    if extra:
        print(f"not built by build.py (delete them): {', '.join(extra)}", file=sys.stderr)
    if stale:
        print(f"out of date, run `python build.py`: {', '.join(stale)}", file=sys.stderr)
    return 1 if stale or too_big or extra else 0


if __name__ == "__main__":
    sys.exit(main())
