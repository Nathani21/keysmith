"""KS005 for JavaScript and TypeScript: keys, passwords and tokens written in the code."""

import bisect
import re
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from js_mask import plain_js
from secret_lines import IN_CODE, TEST_FILE, masked
from secret_text import is_real_default, is_secret_value, names_a_secret

STORED = "a password, key or token" + IN_CODE
USED = "the key given to this function" + IN_CODE
DEFAULT = "without this setting, the app runs with a secret written in the code; stop with an error instead"

# Matched against plain_js() output, where a backtick is a quote.
# name = "...", name: "...", "name": "...", config["name"] = "...", name: string = "...", name === "..."
NAMED_VALUE = re.compile(
    r"(?<![\w$])([\w$]+)(?:['\"]\]?)?\s*(?::\s*[\w$.<>|\[\] ]{1,60}=(?!=)|[!=]==?|=|:)\s*(?=['\"])"
)
# process.env.NAME || "...", import.meta.env.NAME ?? "..."
SETTING_DEFAULT = re.compile(r"\benv\s*(?:\.\s*|\[\s*['\"])([\w$]+)(?:['\"]\s*\])?\s*(?:\|\||\?\?)\s*(?=['\"])")
# The key is the second argument, or the first one of cookieParser().
KEY_CALL = re.compile(
    r"\b(?:(?:jwt|jsonwebtoken)\s*\.\s*(?:sign|verify)|create(?:Hmac|(?:C|Dec)ipher(?:iv)?)"
    r"|CryptoJS\s*\.\s*(?:\w+\s*\.\s*(?:en|de)crypt|Hmac\w+)|(cookieParser))\s*\("
)
SESSION_SECRET = re.compile(r"\b(?:session|expressSession)\s*\(\s*\{[^;]{0,400}?\bsecret\s*:\s*\[?\s*(?=['\"])")
# jose: .sign(new TextEncoder().encode("...")), const secret = new TextEncoder().encode("...")
ENCODED_KEY = re.compile(
    r"(?:\.\s*sign\(|(?:secret|key)\w{0,40}\s*=|jwtVerify\([^,()]*,)\s*new\s+TextEncoder\(\s*\)\s*\.\s*encode\(\s*(?=['\"])", re.I
)
# "..." or Buffer.from("...") or name, as a whole argument
KEY_VALUE = re.compile(
    r"\s*(?:(?:Buffer\s*\.\s*from|[\w$.]+\s*\.\s*parse)\(\s*)?"
    r"(?:(?=['\"])|([A-Za-z_$][\w$]*)\s*(?:[,)]|\Z))"
)
PROTOCOL_LABEL = re.compile(r"WebAppData|Bitcoin seed|ed25519 seed|mnemonic|.*PUBLIC KEY", re.S)
ASSIGNED = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?::[^=;,(){}]{1,60})?=(?![=>])\s*")
PARAMETERS = re.compile(r"(?<!\bif )(?<!\bif)\(([^()]{0,300})\)\s*(?::[^=;{()]{0,60})?(?:=>|\{)|([\w$]+)\s*=>")
MAX_SEARCHED = 2_000_000  # brackets and commas read per file, so hostile files stay fast


def _string_at(code: str, text: str, offset: int) -> str:
    """The text of the string literal that starts at this offset; "" for a template literal with code in it."""
    end = code.find(code[offset], offset + 1)
    value = text[offset + 1 : end] if end > 0 else ""
    return "" if text[offset] == "`" and "${" in value else value


def _second_argument(code: str, start: int) -> tuple:
    """(offset just after the first comma of a call, or -1; how many brackets and commas were read)."""
    depth = count = 0
    for match in re.compile(r"[()\[\]{},]").finditer(code, start, start + 2000):
        count += 1
        if match.group() == "," and not depth:
            return match.end(), count
        depth += {"(": 1, "[": 1, "{": 1, ",": 0}.get(match.group(), -1)
        if depth < 0:
            break
    return -1, count


def _constants(code: str) -> dict:
    """Name -> where its only value in the file starts. Parameters and changed names are left out."""
    values = {}
    for match in ASSIGNED.finditer(code):
        values[match.group(1)] = -1 if match.group(1) in values else match.end()
    for match in PARAMETERS.finditer(code):
        for name in re.findall(r"[\w$]+", match.group(1) or match.group(2) or ""):
            values.pop(name, None)
    return values


def _key_offset(code: str, start: int, constants: dict) -> int:
    """Where the string used as a key starts, directly or through a name; or -1."""
    found = KEY_VALUE.match(code, start) if start >= 0 else None
    if found and found.group(1):
        start = constants.get(found.group(1), -1)
        found = KEY_VALUE.match(code, start) if start >= 0 else None
    return found.end() if found and not found.group(1) else -1


@rule("KS005")
def ks005_hardcoded_secret(name: str, language: str, text: str) -> Iterator[Finding]:
    """A key, password or token written in the code (JS/TS)."""
    if language not in ("javascript", "typescript") or TEST_FILE.search(name):
        return
    lines, starts = line_index(text)
    problems = {}  # line -> (severity, message); the first one found for a line is kept
    code = plain_js(text)
    for match in SETTING_DEFAULT.finditer(code):
        if names_a_secret(match.group(1)) and is_real_default(_string_at(code, text, match.end())):
            problems.setdefault(bisect.bisect_right(starts, match.end()), ("medium", DEFAULT))
    for match in NAMED_VALUE.finditer(code):
        if names_a_secret(match.group(1)):
            if is_secret_value(match.group(1), _string_at(code, text, match.end())):
                problems.setdefault(bisect.bisect_right(starts, match.end()), ("high", STORED))
    keys = [match.end() for pattern in (SESSION_SECRET, ENCODED_KEY) for match in pattern.finditer(code)]
    calls, searched = list(KEY_CALL.finditer(code)), 0
    constants = _constants(code) if calls else {}
    for match in calls:
        start, count = (match.end(), 0) if match.group(1) else _second_argument(code, match.end())
        searched += count
        if searched > MAX_SEARCHED:
            break
        keys.append(_key_offset(code, start, constants))
    for offset in keys:
        value = _string_at(code, text, offset) if offset >= 0 else ""
        if value and not PROTOCOL_LABEL.match(value):
            problems.setdefault(bisect.bisect_right(starts, offset), ("high", USED))
    for line, (severity, message) in sorted(problems.items()):
        yield Finding("KS005", severity, name, line, message, masked(snippet_at(lines, line)))
