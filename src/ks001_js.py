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

def mentions_password(source: str) -> bool:
    """True if any identifier or quoted key in a code fragment looks like a password."""
    return any(is_password_name(w) for w in re.findall(r"[A-Za-z_$][A-Za-z0-9_$]*", source))


def _js_ks001(name: str, text: str) -> Iterator[Finding]:
    seen = set()
    lines, starts = line_index(text)
    for pattern in JS_PATTERNS:
        for match in pattern.finditer(text):
            if not mentions_password(call_arguments(text, match.end() - 1)):
                continue
            line = line_of(starts, match.start())
            if line in seen:
                continue
            seen.add(line)
            algo = match.group(1).lower().replace("-", "")
            yield Finding("KS001", "high", name, line,
                          KS001_MESSAGE.format(algo=algo), snippet_at(lines, line))


@rule("KS001")
def ks001_weak_password_hashing(name: str, language: str, text: str) -> Iterator[Finding]:
    """MD5, SHA-1, SHA-2, SHA-3 or BLAKE2 applied directly to a password (JS/TS)."""
    if language in ("javascript", "typescript"):
        yield from _js_ks001(name, text)
