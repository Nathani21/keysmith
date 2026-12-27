"""Shared by the KS005 rules: placeholders, test files, and reports that never repeat a secret."""

import re

IN_CODE = " is written in the code; move it out of the code and replace it, because everyone who reads the code has it"

TEST_FILE = re.compile(
    r"(?:^|/)(?:tests?|testing|__tests__|spec|e2e|fixtures?|__mocks__|mocks?|examples?|samples?|docs?)/"
    r"|(?:^|/)(?:test_[^/]*|conftest)\.py$|[._-](?:test|spec|stories|mock)s?\.\w+$",
    re.I,
)

PLACEHOLDER = re.compile(
    r"example|placeholder|dummy|fake|sample|redacted|insert|replace|todo|your|xxx|\*\*\*|\.\.\.|123456789|abcdef"
    r"|not[-_ ]?(?:needed|used|set|real|required)|^(?:none|null|undefined|empty|test|todo)$|[<>{}]|%\(|%s|^\$|\$\(",
    re.I,
)


def is_placeholder(value: str) -> bool:
    """your-key-here, <password>, ${TOKEN}, xxxx."""
    return bool(PLACEHOLDER.search(value)) or len(set(value)) < 4


def masked(snippet: str) -> str:
    """Hide the strings in a line, so a report never repeats a secret."""

    def hide(match):
        before, quote, value, close = match.groups()
        if before and re.fullmatch(r"[A-Za-z_]{1,40}", value):  # getenv("SECRET_KEY"), config["password"]
            return match.group()
        return f"{before or ''}{quote}{value[:4] if len(value) >= 12 else ''}****{close}"

    literal = r"(\bget(?:env)?\(\s*|\w\[\s*)?(\"\"\"|'''|[\"'`])((?:\\.|(?!\2).)+)(\2|\Z)"
    line = re.sub(r"(://[^\s:@/]*:)[^\s@]+@", r"\1****@", re.sub(literal, hide, snippet))
    # and long keys outside quotes: in comments, or on a later line of a long string
    return re.sub(r"(?=[\w+/=-]*\d)(?=[\w+/=-]*[A-Za-z])([\w+/=-]{4})[\w+/=-]{16,}", r"\1****", line)
