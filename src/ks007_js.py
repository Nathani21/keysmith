"""KS007 for JavaScript and TypeScript: password hashing that is too fast, or has a fixed salt."""

import bisect
import re
from typing import Any, Callable, Iterator

from core import Finding, line_index, rule, snippet_at
from js_mask import plain_js
from js_values import Reader
from kdf_costs import (
    FIXED_SALT, SHORT_SALT, argon2_problem, bcrypt_problem, pbkdf2_problem, scrypt_problem, worst,
)
from skipped_paths import TEST_FILE

CRYPTO_JS_DEFAULT = "PBKDF2 without iterations: crypto-js before 4.2 runs only 1; set 600,000 with SHA256"
CALL = re.compile(
    r"(?<!function )\b(?:(pbkdf2(?:Sync|Async)?)|(scrypt(?:Sync|Async)?)|(PBKDF2)|bcrypt(?:js)?\s*\.\s*(hash(?:Sync)?)"
    r"|(genSalt(?:Sync)?)|argon2\s*\.\s*(hash))\s*\("
)
WEB_CRYPTO = re.compile(r"\{(?=[^{}]{0,400}?\bname\s*:\s*['\"]PBKDF2['\"])")
CALLBACK = re.compile(r"(?:async\s*)?(?:\(|function\b|[\w$]+\s*=>)")
RANDOM = re.compile(r"(?:[\w$]+\s*\.\s*)*randomBytes(?:Sync)?\s*\(\s*(\d+)\s*\)(?:\s*\.\s*toString\([^()]*\))?")
# "salt", Buffer.from("salt", "hex"), new TextEncoder().encode("salt"), CryptoJS.enc.Hex.parse("00ff")
FIXED = re.compile(
    r"(?:(?:new\s+)?[\w$.]+(?:\(\s*\))?\s*\.\s*(?:from|encode|parse)\s*\(\s*)?"
    r"(['\"])[^'\"(]*\1\s*(?:,\s*['\"][^'\"]*['\"]\s*)?\)?"
)


def _salt(read: Reader, text: str) -> list:
    """[(severity, message)] for a salt."""
    text = read.follow(text)
    made = RANDOM.fullmatch(text)
    if made and int(made.group(1)[:9]) < 16:
        return [("low", SHORT_SALT.format(made.group(1)))]
    return [("medium", FIXED_SALT)] if FIXED.fullmatch(text) else []


def _check(problem: Callable, *settings: Any) -> list:
    """What this problem function says, or [] if a setting is not known."""
    return [] if None in settings else problem(*settings)


def _scrypt(read: Reader, rest: list, sync: bool) -> list:
    """Node's scrypt(password, salt, length, options), scrypt-js and @noble/hashes, from the third argument on."""
    if len(rest) >= 4:  # scrypt-js: N, r, p, length
        return _check(scrypt_problem, *(read.number(text) for text in rest[:3]))
    if not rest:
        return []
    options, third = {}, read.follow(rest[0])
    if third.startswith("{"):
        options = read.options(third)
    elif not third and len(rest) == 1 and not sync:
        return []  # Node's length or @noble/hashes options
    elif len(rest) > 1 and not CALLBACK.match(read.follow(rest[1])):
        options = read.options(rest[1])
    if options is None:
        return []
    names = (("N", "cost", "16384"), ("r", "blockSize", "8"), ("p", "parallelization", "1"))
    return _check(scrypt_problem, *(read.number(options.get(a) or options.get(b) or usual) for a, b, usual in names))


def _problems(read: Reader, match: re.Match) -> list:
    """[(severity, message)] for one call."""
    pbkdf2, scrypt, crypto_js, bcrypt_hash, bcrypt_salt, _ = match.groups()
    arguments = read.pieces(match.end())
    if any(text.startswith("...") for text in arguments):
        return []  # the other positions are not known
    if bcrypt_salt:
        return _check(bcrypt_problem, read.number(arguments[0])) if arguments else []
    if len(arguments) < 2:
        return []
    password, second, *rest = arguments
    salt = _salt(read, second)
    if bcrypt_hash:
        return _check(bcrypt_problem, read.number(second)) or salt
    if scrypt:
        return salt + _scrypt(read, rest, scrypt.endswith("Sync"))
    if crypto_js:
        options = read.options(rest[0]) if rest else {}
        if options is None:
            return salt
        if "iterations" not in options:
            return salt + [("high", CRYPTO_JS_DEFAULT)]
        hash_name = options.get("hasher", "SHA256").rpartition(".")[2]
        return salt + _check(pbkdf2_problem, read.number(options["iterations"]), hash_name)
    if pbkdf2:
        if len(rest) == 2 and read.follow(rest[1]).startswith("{"):  # @noble/hashes: hash, password, salt, { c }
            count = (read.options(rest[1]) or {}).get("c", "")
            return _salt(read, rest[0]) + _check(pbkdf2_problem, read.number(count), password)
        if len(rest) == 2 and read.number(rest[0]) is None:
            return []  # Node or @noble/hashes: either could be the salt
        hash_name = read.follow(rest[2]) if len(rest) > 2 else ""
        return salt + (_check(pbkdf2_problem, read.number(rest[0]), hash_name) if rest else [])
    options = read.options(second) or {}
    found = _salt(read, options.get("salt", ""))
    if {"memoryCost", "timeCost"} & set(options):
        costs = options.get("memoryCost", "65536"), options.get("timeCost", "3")
        found += _check(argon2_problem, *map(read.number, costs))
    return found


@rule("KS007")
def ks007_weak_kdf(name: str, language: str, text: str) -> Iterator[Finding]:
    """PBKDF2, scrypt, bcrypt or Argon2 with a low cost or a fixed salt (JS/TS)."""
    known = language in ("javascript", "typescript") and re.search(r"pbkdf2|scrypt|bcrypt|argon2|genSalt", text, re.I)
    if not known or TEST_FILE.search(name):
        return
    code = plain_js(text)
    read = Reader(code)
    found = [(match.start(), _problems(read, match)) for match in CALL.finditer(code)]
    for match in WEB_CRYPTO.finditer(code):
        options = read.options("{" + ", ".join(read.pieces(match.end())) + "}") or {}
        cost = _check(pbkdf2_problem, read.number(options.get("iterations", "")), options.get("hash", ""))
        found.append((match.start(), _salt(read, options.get("salt", "")) + cost))
    lines, starts = line_index(text)
    by_line = {}
    for offset, problems in found:
        if problems:
            by_line.setdefault(bisect.bisect_right(starts, offset), []).extend(problems)
    for line, problems in sorted(by_line.items()):
        severity, message = worst(problems)
        yield Finding("KS007", severity, name, line, message, snippet_at(lines, line))
