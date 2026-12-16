#!/usr/bin/env python3
"""keysmith scanner: finds cryptography mistakes in source code.

Standard library only, and a single file on purpose: Agensi runs each
script alone from a temporary file, so it cannot import anything else
from the skill package. Everything the scanner needs lives here.

Usage:
    python scan.py <path> [--format text|json]

Exit codes:
    0  scan finished, no findings
    1  scan finished, findings reported
    2  the scan could not run (bad path, bad arguments)
"""

from __future__ import annotations

import argparse
import ast
import functools
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional, Sequence

VERSION = "0.2.0"

# Files bigger than this are skipped (minified bundles, generated code).
MAX_FILE_BYTES = 1_000_000

# Bytes read to decide whether a file is binary.
BINARY_SNIFF_BYTES = 8192

# Folders that hold dependencies, build output or tool caches, not the
# project's own code.
SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".tox",
        ".nox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "site-packages",
        "dist",
        "build",
        ".next",
        "vendor",
    }
)

# File extension (lowercase) -> language name used by the rules.
LANGUAGES = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "typescript",
}

SEVERITIES = ("critical", "high", "medium", "low")


@dataclass(frozen=True)
class Finding:
    """One cryptography mistake found at one line of one file."""

    rule: str
    severity: str
    path: str
    line: int
    message: str
    snippet: str


@dataclass
class ScanResult:
    """Everything one scan produced."""

    files_scanned: int = 0
    findings: list = field(default_factory=list)
    skipped: list = field(default_factory=list)


# A rule receives (relative path, language, file text) and yields findings.
Rule = Callable[[str, str, str], Iterable[Finding]]

# Every rule registered with @rule, in ID order.
RULES: list = []

# Longest snippet shown in a report; longer lines are cut.
MAX_SNIPPET = 120


def rule(rule_id: str) -> Callable:
    """Register a rule function under its ID (KS001, KS002, ...)."""

    def register(func: Callable) -> Callable:
        func.rule_id = rule_id
        RULES.append(func)
        return func

    return register


def snippet_at(text: str, line: int) -> str:
    """The stripped source line, cut to MAX_SNIPPET characters."""
    lines = text.splitlines()
    if not 1 <= line <= len(lines):
        return ""
    stripped = lines[line - 1].strip()
    if len(stripped) > MAX_SNIPPET:
        return stripped[: MAX_SNIPPET - 3] + "..."
    return stripped


def line_of(text: str, offset: int) -> int:
    """1-based line number of a character offset."""
    return text.count("\n", 0, offset) + 1


@functools.lru_cache(maxsize=4)
def parse_python(text: str) -> ast.Module:
    """Parse Python once per file; every Python rule shares the tree."""
    return ast.parse(text)


# --- Names that look like passwords -----------------------------------------

PASSWORD_WORDS = frozenset({"password", "passwd", "passphrase", "pwd", "pw", "pass"})

# A password word next to one of these names something that is not a password
# (a reset token, a length limit, a form label), so it is not flagged.
NOT_A_PASSWORD = frozenset(
    {"token", "reset", "url", "link", "hint", "policy", "length", "len", "min", "max",
     "label", "field", "regex", "pattern", "prompt", "file", "path", "hash", "hashed"}
)


def name_parts(identifier: str) -> list:
    """Split snake_case and camelCase into lowercase words."""
    return [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", identifier)]


def is_password_name(identifier: str) -> bool:
    """True for names like password, user_pwd, newPassword; false for passport."""
    parts = set(name_parts(identifier))
    return bool(parts & PASSWORD_WORDS) and not parts & NOT_A_PASSWORD


def mentions_password(source: str) -> bool:
    """True if any identifier or quoted key in a code fragment looks like a password."""
    return any(is_password_name(w) for w in re.findall(r"[A-Za-z_$][A-Za-z0-9_$]*", source))


# --- KS001: weak password hashing ---------------------------------------------

KS001_MESSAGE = "fast hash ({algo}) applied to a password; use Argon2id, scrypt or bcrypt"

FAST_HASHES = frozenset(
    {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_224", "sha3_256",
     "sha3_384", "sha3_512", "blake2b", "blake2s"}
)

# pycryptodome modules: Crypto.Hash.SHA256.new(data)
PYCRYPTO_HASHES = frozenset({"MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512",
                             "SHA3_256", "SHA3_512", "BLAKE2b", "BLAKE2s"})


def _python_hash_aliases(tree: ast.Module) -> tuple:
    """Names bound to the hashlib module, and to fast hash functions."""
    modules, functions = set(), {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "hashlib":
                    modules.add(alias.asname or "hashlib")
        elif isinstance(node, ast.ImportFrom) and node.module == "hashlib":
            for alias in node.names:
                if alias.name in FAST_HASHES:
                    functions[alias.asname or alias.name] = alias.name
    return modules, functions


def _python_hash_call(call: ast.Call, modules: set, functions: dict) -> tuple:
    """(algorithm, data arguments) if this call creates a fast hash, else (None, [])."""
    func = call.func
    data = list(call.args) + [k.value for k in call.keywords if k.arg in ("data", "string")]
    if isinstance(func, ast.Name) and func.id in functions:
        return functions[func.id], data
    if isinstance(func, ast.Attribute):
        owner = func.value
        if isinstance(owner, ast.Name) and owner.id in modules:
            if func.attr in FAST_HASHES:
                return func.attr, data
            if func.attr == "new" and call.args and isinstance(call.args[0], ast.Constant):
                algo = str(call.args[0].value).lower().replace("-", "")
                if algo in FAST_HASHES:
                    return algo, data[1:]
        if func.attr == "new":
            owner_name = owner.id if isinstance(owner, ast.Name) else getattr(owner, "attr", "")
            if owner_name in PYCRYPTO_HASHES:
                return owner_name.lower(), data
    return None, []


def _python_ks001(name: str, text: str) -> Iterator[Finding]:
    tree = parse_python(text)
    modules, functions = _python_hash_aliases(tree)
    hash_vars = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            algo, _ = _python_hash_call(node.value, modules, functions)
            if algo:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        hash_vars[target.id] = algo
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        algo, data = _python_hash_call(node, modules, functions)
        func = node.func
        if algo is None and isinstance(func, ast.Attribute) and func.attr == "update":
            if isinstance(func.value, ast.Name) and func.value.id in hash_vars:
                algo, data = hash_vars[func.value.id], list(node.args)
        if algo and any(mentions_password(ast.unparse(arg)) for arg in data):
            yield Finding("KS001", "high", name, node.lineno,
                          KS001_MESSAGE.format(algo=algo), snippet_at(text, node.lineno))


JS_HASH = "md5|sha1|sha224|sha256|sha384|sha512|sha3-256|sha3-512|ripemd160"
JS_PATTERNS = (
    # crypto.createHash('sha256').update(password)
    re.compile(r"createHash\(\s*['\"`](" + JS_HASH + r")['\"`]\s*\)\s*\.update\(([^)]*)", re.I),
    # md5(password), sha256(password), CryptoJS.SHA256(password)
    re.compile(r"(?<![\w.'\"`])(?:CryptoJS\.)?(md5|sha1|sha256|sha512|sha3)\s*\(([^)]*)", re.I),
    # crypto.subtle.digest('SHA-256', encoder.encode(password))
    re.compile(r"subtle\.digest\(\s*['\"`](SHA-\d+)['\"`]\s*,([^)]*)", re.I),
)


def _js_ks001(name: str, text: str) -> Iterator[Finding]:
    seen = set()
    for pattern in JS_PATTERNS:
        for match in pattern.finditer(text):
            if not mentions_password(match.group(2)):
                continue
            line = line_of(text, match.start())
            if line in seen:
                continue
            seen.add(line)
            algo = match.group(1).lower().replace("-", "")
            yield Finding("KS001", "high", name, line,
                          KS001_MESSAGE.format(algo=algo), snippet_at(text, line))


@rule("KS001")
def ks001_weak_password_hashing(name: str, language: str, text: str) -> Iterator[Finding]:
    """MD5, SHA-1, SHA-2, SHA-3 or BLAKE2 applied directly to a password."""
    if language == "python":
        yield from _python_ks001(name, text)
    else:
        yield from _js_ks001(name, text)


def language_for(path: Path) -> Optional[str]:
    """Return the language the scanner reads this file as, or None."""
    return LANGUAGES.get(path.suffix.lower())


def iter_candidate_files(root: Path) -> Iterator[Path]:
    """Yield files under root with a known language, skipping SKIP_DIRS.

    Symbolic links are never followed, so a link cannot pull files from
    outside the project into the scan.
    """
    if root.is_file():
        if language_for(root) is not None:
            yield root
        return
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            path = Path(current) / name
            if path.is_symlink():
                continue
            if language_for(path) is not None:
                yield path


def read_source(path: Path) -> tuple:
    """Read a source file as text.

    Returns (text, None) on success or (None, reason) when the file is
    skipped. Bytes that are not valid UTF-8 are replaced, never fatal.
    """
    try:
        size = path.stat().st_size
    except OSError as error:
        return None, f"unreadable: {error.strerror or error}"
    if size > MAX_FILE_BYTES:
        return None, f"too large ({size} bytes, limit {MAX_FILE_BYTES})"
    try:
        data = path.read_bytes()
    except OSError as error:
        return None, f"unreadable: {error.strerror or error}"
    if b"\x00" in data[:BINARY_SNIFF_BYTES]:
        return None, "binary"
    return data.decode("utf-8", errors="replace"), None


def relative_name(path: Path, root: Path) -> str:
    """Path shown in reports: relative to the scan root, with forward slashes."""
    if root.is_file():
        return path.name
    return path.relative_to(root).as_posix()


def scan_path(root: Path, rules: Optional[Sequence] = None) -> ScanResult:
    """Scan a file or folder and return findings sorted by path and line.

    Raises FileNotFoundError when root does not exist.
    """
    if not root.exists():
        raise FileNotFoundError(f"no such file or folder: {root}")
    active = RULES if rules is None else rules
    result = ScanResult()
    for path in iter_candidate_files(root):
        name = relative_name(path, root)
        text, reason = read_source(path)
        if text is None:
            result.skipped.append({"path": name, "reason": reason})
            continue
        language = language_for(path)
        if language == "python":
            try:
                parse_python(text)
            except (SyntaxError, ValueError) as error:
                line = getattr(error, "lineno", None)
                where = f" (line {line})" if line else ""
                result.skipped.append({"path": name, "reason": f"not valid Python 3{where}"})
                continue
        result.files_scanned += 1
        for rule in active:
            result.findings.extend(rule(name, language, text))
    result.findings.sort(key=lambda f: (f.path, f.line, f.rule))
    return result


def to_json(result: ScanResult) -> str:
    """Machine-readable report. Never includes absolute paths."""
    report = {
        "tool": "keysmith",
        "version": VERSION,
        "files_scanned": result.files_scanned,
        "findings": [asdict(f) for f in result.findings],
        "skipped": result.skipped,
    }
    return json.dumps(report, indent=2)


def to_text(result: ScanResult) -> str:
    """Human-readable report."""
    lines = []
    for f in result.findings:
        lines.append(f"{f.path}:{f.line}: [{f.severity}] {f.rule} {f.message}")
        if f.snippet:
            lines.append(f"    {f.snippet}")
    for s in result.skipped:
        lines.append(f"skipped {s['path']}: {s['reason']}")
    count = len(result.findings)
    noun = "finding" if count == 1 else "findings"
    lines.append(f"keysmith {VERSION}: {result.files_scanned} files scanned, {count} {noun}")
    return "\n".join(lines)


def main(argv: Optional[Sequence] = None) -> int:
    """Command-line entry point. Returns the exit code."""
    parser = argparse.ArgumentParser(
        prog="scan.py", description="Find cryptography mistakes in source code."
    )
    parser.add_argument("path", help="file or folder to scan")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)

    try:
        result = scan_path(Path(args.path))
    except FileNotFoundError as error:
        print(f"keysmith: {error}", file=sys.stderr)
        return 2

    print(to_json(result) if args.format == "json" else to_text(result))
    return 1 if result.findings else 0


if __name__ == "__main__":
    sys.exit(main())
