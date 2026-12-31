"""KS001 for JavaScript and TypeScript: fast hashes applied to passwords."""

import re
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from js_helpers import call_arguments, line_of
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
JS_KEPT = re.compile(r"(?<![\w$.])([\w$]+)\s*=\s*(?:\w+\.)?createHash\(\s*['\"`](" + JS_HASH + r")['\"`]\s*\)", re.I)
JS_UPDATE = re.compile(r"(?<![\w$.])([\w$]+)\s*\.\s*update\s*\(")
JS_NEXT_UPDATE = re.compile(r"\)\s*\.\s*update\s*\(")
MAX_UPDATES = 5
# Characters of arguments read per file, so hostile files stay fast.
MAX_ARGUMENTS_READ = 3_000_000


def mentions_password(source: str) -> bool:
    """True if any identifier or quoted key in a code fragment looks like a password."""
    return any(is_password_name(w) for w in re.findall(r"[A-Za-z_$][A-Za-z0-9_$]*", source))


def _hashes_password(text: str, opened: int, read: list) -> bool:
    """Is a password in this call's arguments, or in the .update(...) calls right after it? read counts characters."""
    for _ in range(MAX_UPDATES):
        if read[0] > MAX_ARGUMENTS_READ:
            return False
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
    """(offset, algorithm) of each hash object that is given a password later on."""
    made = [(match.start(), match.group(1), match) for match in JS_KEPT.finditer(text)]
    names, latest, position = {name for _, name, _ in made}, {}, 0
    for update in JS_UPDATE.finditer(text) if made else ():
        while position < len(made) and made[position][0] < update.start():
            latest[made[position][1]] = made[position][2]
            position += 1
        match = latest.get(update.group(1)) if update.group(1) in names else None
        if match and _hashes_password(text, update.end() - 1, read):
            yield match.start(), match.group(2)


def _js_ks001(name: str, text: str) -> Iterator[Finding]:
    read = [0]
    found = [
        (match.start(), match.group(1))
        for pattern in JS_PATTERNS
        for match in pattern.finditer(text)
        if _hashes_password(text, match.end() - 1, read)
    ]
    lines, starts = line_index(text)
    seen = set()
    for offset, algorithm in [*found, *_kept_hashes(text, read)]:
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
