"""KS001 for JavaScript and TypeScript: fast hashes applied to passwords."""

import re
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from js_helpers import call_arguments, line_of
from js_mask import plain_js
from js_scopes import hidden_parts, is_hidden
from names import is_password_name

KS001_MESSAGE = "fast hash ({algo}) applied to a password; use Argon2id, scrypt or bcrypt"

JS_HASH = "md5|sha1|sha224|sha256|sha384|sha512|sha3-256|sha3-512|ripemd160"
# Each pattern ends at the "(" whose arguments are checked for a password.
JS_PATTERNS = (
    # crypto.createHash('sha256').update(password)
    re.compile(r"createHash\(\s*['\"`](" + JS_HASH + r")['\"`]\s*\)\s*\.update\s*\(", re.I),
    # md5(password), sha256(password), CryptoJS.SHA256(password)
    re.compile(r"(?<![\w.'\"`])(?:CryptoJS\.)?(md5|sha1|sha256|sha512|sha3)\s*\(", re.I),
    # crypto.subtle.digest('SHA-256', encoder.encode(password))
    re.compile(r"subtle\.digest\s*\((?=\s*['\"`](SHA-\d+)['\"`])", re.I),
)

# const hash = createHash('md5'); ... hash.update(password)
JS_KEPT = re.compile(
    r"(?:\b(const|let|var)\s+)?(?<![\w$.])([\w$]+)\s*(?::\s*[\w$.]+\s*)?=\s*(?:\w+\.)?(createHash)\(\s*['\"`](" + JS_HASH + r")['\"`]\s*\)",
    re.I,
)
JS_NEXT_UPDATE = re.compile(r"\)\s*\.\s*update\s*\(")
MAX_UPDATES = 5
MAX_KEPT = 1000  # hash objects followed per file, each for this many characters
MAX_FOLLOWED = 5000
# Characters of arguments read per file, so hostile files stay fast.
MAX_ARGUMENTS_READ = 3_000_000


class TooManyHashCalls(Exception):
    """The file was not read to the end; the report lists it as skipped."""


def mentions_password(source: str) -> bool:
    """True if any identifier or quoted key in a code fragment looks like a password."""
    return any(is_password_name(w) for w in re.findall(r"[A-Za-z_$][A-Za-z0-9_$]*", source))


def _hashes_password(text: str, opened: int, read: list) -> bool:
    """Is a password in this call's arguments, or in the .update(...) calls right after it? read counts characters."""
    for _ in range(MAX_UPDATES):
        if read[0] > MAX_ARGUMENTS_READ:
            raise TooManyHashCalls
        arguments = call_arguments(text, opened)
        read[0] += len(arguments)
        if mentions_password(arguments):
            return True
        following = JS_NEXT_UPDATE.match(text, opened + 1 + len(arguments))
        if not following:
            return False
        opened = following.end() - 1
    return False


def _kept_hashes(text: str, read: list) -> Iterator[tuple]:
    """(offset, algorithm) of each hash object that is given a password later on.

    A hash is followed until its name is given another value or, for const, let and var, its block ends.
    """
    made = list(JS_KEPT.finditer(text))[:MAX_KEPT]
    if not made:
        return
    code = plain_js(text)
    hidden = hidden_parts(code, {match.group(2) for match in made})
    for match in made:
        name, depth = match.group(2), 0
        used = re.compile(rf"[{{}}]|(?<![\w$.]){re.escape(name)}\s*(?:(\.\s*update\s*\()|=(?![=>]))")
        for step in used.finditer(code, match.end(), match.end() + MAX_FOLLOWED):
            if step.group() in "{}":
                depth += 1 if step.group() == "{" else -1
                if depth < 0 and match.group(1):
                    break
            elif is_hidden(hidden, name, step.start()):
                continue
            elif not step.group(1):
                break
            elif _hashes_password(text, step.end() - 1, read):
                yield match.start(3), match.group(4)
                break


def _js_ks001(name: str, text: str) -> Iterator[Finding]:
    lines, starts = line_index(text)
    seen, read = set(), [0]

    def found() -> Iterator[tuple]:
        for pattern in JS_PATTERNS:
            for match in pattern.finditer(text):
                if _hashes_password(text, match.end() - 1, read):
                    yield match.start(), match.group(1)
        yield from _kept_hashes(text, read)

    for offset, algorithm in found():
        line = line_of(starts, offset)
        if line not in seen:
            seen.add(line)
            message = KS001_MESSAGE.format(algo=algorithm.lower().replace("-", ""))
            yield Finding("KS001", "high", name, line, message, snippet_at(lines, line))


@rule("KS001")
def ks001_weak_password_hashing(name: str, language: str, text: str) -> Iterator[Finding]:
    """MD5, SHA-1, SHA-2, SHA-3 or BLAKE2 applied directly to a password (JS/TS)."""
    if language in ("javascript", "typescript"):
        yield from _js_ks001(name, text)
