"""Scanner plumbing shared by every generated script: files, reports, command line."""

import argparse
import ast
import bisect
import functools
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Iterator, Optional, Sequence

VERSION = "0.3.0"

# Files bigger than this are skipped (minified bundles, generated code).
MAX_FILE_BYTES = 1_000_000

# Bytes read to decide whether a file is binary.
BINARY_SNIFF_BYTES = 8192

# Dependency, build and cache folders: not the project's own code.
SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__",
    ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "site-packages",
    "dist", "build", ".next", "vendor",
})

# File extension (lowercase) -> language name used by the rules.
LANGUAGES = {
    ".py": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "typescript",
}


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


# Every @rule, in ID order. A rule takes (path, language, text) and yields Findings.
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


def line_index(text: str) -> tuple:
    """(lines, start offset of each line). Build once per file and reuse."""
    starts = [0]
    for match in re.finditer("\n", text):
        starts.append(match.end())
    return text.splitlines(), starts


def snippet_at(lines: list, line: int) -> str:
    """The stripped source line, cut to MAX_SNIPPET characters."""
    if not 1 <= line <= len(lines):
        return ""
    stripped = lines[line - 1].strip()
    if len(stripped) > MAX_SNIPPET:
        return stripped[: MAX_SNIPPET - 3] + "..."
    return stripped


def line_of(starts: list, offset: int) -> int:
    """1-based line number of a character offset."""
    return bisect.bisect_right(starts, offset)


@functools.lru_cache(maxsize=4)
def parse_python(text: str) -> ast.Module:
    """Parse Python once per file; every Python rule shares the tree."""
    return ast.parse(text)

# Set again at the end of each generated script: its file name and the
# languages it reads. Files in other languages are left to the other script.
SCRIPT_NAME = "keysmith"
ACTIVE_LANGUAGES = frozenset(LANGUAGES.values())


def language_for(path: Path) -> Optional[str]:
    """Return the language this script reads the file as, or None."""
    language = LANGUAGES.get(path.suffix.lower())
    return language if language in ACTIVE_LANGUAGES else None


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
            except RecursionError:
                result.skipped.append({"path": name, "reason": "too deeply nested to parse"})
                continue
            except (SyntaxError, ValueError) as error:
                line = getattr(error, "lineno", None)
                where = f" (line {line})" if line else ""
                result.skipped.append({"path": name, "reason": f"not valid Python 3{where}"})
                continue
        result.files_scanned += 1
        for check in active:
            try:
                result.findings.extend(check(name, language, text))
            except RecursionError:
                rule_id = getattr(check, "rule_id", "a rule")
                result.skipped.append(
                    {"path": name, "reason": f"{rule_id}: code too deeply nested to analyse"}
                )
    result.findings.sort(key=lambda f: (f.path, f.line, f.rule))
    return result


def to_json(result: ScanResult) -> str:
    """Machine-readable report. Never includes absolute paths."""
    report = {
        "tool": "keysmith",
        "version": VERSION,
        "scanner": SCRIPT_NAME,
        "languages": sorted(ACTIVE_LANGUAGES),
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
    lines.append(f"{SCRIPT_NAME} {VERSION}: {result.files_scanned} files scanned, {count} {noun}")
    return "\n".join(lines)


def main(argv: Optional[Sequence] = None) -> int:
    """Command-line entry point. Returns the exit code."""
    parser = argparse.ArgumentParser(
        prog=SCRIPT_NAME, description="Find cryptography mistakes in source code."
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
