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
import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional, Sequence

VERSION = "0.1.0"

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

# Rules are added here in later versions, one rule family per release.
RULES: list = []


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
        result.files_scanned += 1
        language = language_for(path)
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
