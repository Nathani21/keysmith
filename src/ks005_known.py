"""KS005 in any language: keys that can be recognised by their format alone."""

import bisect
import re
from typing import Iterator

from core import Finding, line_index, rule
from secret_lines import IN_CODE, is_placeholder, secret_findings
from skipped_paths import TEST_FILE

# (severity, what it is, pattern). Formats from each provider, precise enough to search a whole file.
KNOWN_KEYS = [
    (severity, what, re.compile(pattern))
    for severity, what, pattern in (
        ("critical", "an AWS access key", r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z2-7]{16}(?![A-Z0-9])"),
        ("critical", "a live payment key", r"\b(?:[sr]k_live_[0-9a-zA-Z]{20,}|FLWSECK-[0-9a-zA-Z]{20,}-X)"),
        ("critical", "a GitHub token", r"\b(?:gh[pousr]_[0-9a-zA-Z]{36}|github_pat_\w{60,})"),
        ("critical", "a GitLab token", r"\bglpat-[\w-]{20,}"),
        ("critical", "a Slack token", r"\bxox[abprs]-\d[\w-]{15,}|hooks\.slack\.com/services/T\w+/B\w+/\w{20,}"),
        ("critical", "an AI provider key", r"\bsk-(?:ant-|proj-|or-v1-)[\w-]{30,}|\bsk-\w{20}T3BlbkFJ\w{20}"),
        ("critical", "a SendGrid key", r"\bSG\.[\w-]{22}\.[\w-]{43}"),
        ("critical", "a package registry token", r"\bnpm_[0-9a-zA-Z]{36}\b|\bpypi-AgE[\w-]{50,}"),
        ("critical", "a Telegram bot token", r"(?<![\w:])\d{8,10}:AA[\w-]{33}(?![\w-])"),
        ("medium", "a Google API key (safe in a web app only if it is restricted)", r"\bAIza[\w-]{35}(?![\w-])"),
    )
]
PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----(?:\\[nr]|[\s\"'`+,()\\])*[\w+/]{40,}")
URL_PASSWORD = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?|mssql|https?|ftp)(?:\+\w+)?://"
    r"([^\s:@/'\"`{}$<>]{0,64}):([^\s:@/'\"`{}$<>]{4,128})@([\w.-]+)"
)
NOT_REAL = re.compile(r"example|xxxx|0000000|1234567", re.I)
# this machine, a name with no dot (a Docker service), or db.example.com
LOCAL_HOST = re.compile(r"127(?:\.\d+){3}|0\.0\.0\.0|.*\bexample\b.*|[\w-]*")


@rule("KS005")
def ks005_known_key(name: str, language: str, text: str) -> Iterator[Finding]:
    """A provider's key, a private key or an address with a password, in code or in a comment."""
    lines, starts = line_index(text)
    found = []  # (line, severity, message, secret)

    def add(severity, what, offset, secret):
        found.append((bisect.bisect_right(starts, offset), severity, what + IN_CODE, secret))

    for severity, what, pattern in KNOWN_KEYS:
        for match in pattern.finditer(text):
            if not NOT_REAL.search(match.group()):
                add(severity, what, match.start(), match.group())
    if not TEST_FILE.search(name):  # tests are full of throwaway keys and addresses
        for match in PRIVATE_KEY.finditer(text):
            add("critical", "a private key", match.start(), match.group())
        for match in URL_PASSWORD.finditer(text):
            user, password, host = match.groups()
            known_default = is_placeholder(password) or password in (user, "password", "pass", "secret")
            if not known_default and not LOCAL_HOST.fullmatch(host):
                add("critical", "an address with a password", match.start(), password)
    yield from secret_findings(name, lines, found)
