"""Shared by the KS005 rules: placeholders, test files, and reports that never repeat a secret."""

import re
from typing import Iterator

from core import Finding, snippet_at

IN_CODE = " is written in the code; move it out of the code and replace it, because everyone who reads the code has it"

TEST_FILE = re.compile(
    r"(?:^|/)(?:tests?|testing|__tests__|spec|e2e|fixtures?|__mocks__|mocks?|examples?|samples?|docs?)/"
    r"|(?:^|/)(?:test_[^/]*|conftest)\.py$|[._-](?:test|spec|stories|mock)s?\.\w+$",
    re.I,
)

# your-api-key, example_key, <password>, {password}, ${TOKEN}; not Flavour2024x, Pa$$w0rd or $ecret9
PLACEHOLDER = re.compile(
    r"(?<![A-Za-z0-9])(?:example|placeholder|dummy|fake|sample|redacted|insert|replace|todo|your)|xxx|\*\*\*|\.\.\."
    r"|123456789|abcdef|not[-_ ]?(?:needed|used|set|real|required)|^(?:none|null|undefined|empty|test)$"
    r"|<[^<>]*>|^\{.*\}$|\{\{|\$[({]|%\(|%s|^\$[A-Z_]+$",
    re.I,
)


def is_placeholder(value: str) -> bool:
    """True for a stand-in, not a real value."""
    return bool(PLACEHOLDER.search(value)) or len(set(value)) < 4


def _cover(value: str) -> str:
    return (value[:4] if len(value) >= 12 else "") + "****"


def masked(line: str, secrets: list) -> str:
    """The line without these secrets, and without the text of its other strings."""

    def hide(match):
        before, quote, value, close = match.groups()
        # getenv("SECRET_KEY"), config["password"], and what is covered already
        if not value or before and re.fullmatch(r"[A-Za-z_]{1,40}", value) or re.fullmatch(r".{0,4}\*{4}", value):
            return match.group()
        return f"{before or ''}{quote}{_cover(value)}{close}"

    for part in [part for secret in secrets for part in secret.splitlines() if len(part) > 5]:
        line = line.replace(part, _cover(part))
    line = snippet_at([line], 1)
    literal = r"(\bget(?:env)?\(\s*|\w\[\s*)?(\"\"\"|'''|[\"'`])((?:\\.|(?!\2).)*)(\2|\Z)"
    line = re.sub(r"(://[^\s:@/]*:)[^\s@]+@", r"\1****@", re.sub(literal, hide, line))
    # and long keys outside quotes: in comments, or on a later line of a long string
    return re.sub(r"(?=[\w+/=-]*\d)(?=[\w+/=-]*[A-Za-z])([\w+/=-]{4})[\w+/=-]{16,}", r"\1****", line)


def secret_findings(path: str, lines: list, found: list) -> Iterator[Finding]:
    """One finding a line, the most severe, from (line, severity, message, secret)."""
    by_line = {}
    for line, severity, message, secret in found:
        by_line.setdefault(line, []).append((severity, message, secret))
    for line, problems in sorted(by_line.items()):
        severity, message, _ = min(problems, key=lambda problem: problem[0])  # critical, high, medium
        snippet = masked(lines[line - 1], [secret for _, _, secret in problems])
        yield Finding("KS005", severity, path, line, message, snippet)
