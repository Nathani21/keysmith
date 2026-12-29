"""KS007 for JavaScript and TypeScript: password hashing that is too fast, or has a fixed salt."""

import bisect
import re
from typing import Any, Callable, Iterator

from core import Finding, line_index, rule, snippet_at
from js_mask import plain_js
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
ASSIGNED = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?::[^=;,(){}]{1,60})?=(?![=>])\s*")
PARAMETERS = re.compile(
    r"(?:\b(if|while|switch|for)\s{0,9})?\(([^()]{0,300})\)\s*(?::[^=;{()]{0,60})?(?:=>|\{)|(?<![\w$])([\w$]+)\s*=>"
)
MARK = re.compile(r"[()\[\]{}'\",;\n]")
NUMBER = re.compile(r"(\d[\d_]*)(?:e(\d))?")
# A name with all its .b and [0], and what is done to it: a += 1, ++a, a.b = 1, or nothing.
# It always takes the whole chain, so a long one is read once.
WRITTEN = re.compile(
    r"(?:(\+\+|--)\s{0,9})?([A-Za-z_$][\w$]*)((?:\s*(?:\.\s*[\w$]+|\[[^\[\]]{0,60}\]))*)"
    r"\s*((?:[-+*/%&|^]|\*\*|<<|>>>?|&&|\|\||\?\?)=|\+\+|--|=(?![=>]))?"
)
CALLBACK = re.compile(r"(?:async\s*)?(?:\(|function\b|[\w$]+\s*=>)")
RANDOM = re.compile(r"(?:[\w$]+\s*\.\s*)*randomBytes(?:Sync)?\s*\(\s*(\d+)\s*\)(?:\s*\.\s*toString\([^()]*\))?")
# "salt", Buffer.from("salt", "hex"), new TextEncoder().encode("salt"), CryptoJS.enc.Hex.parse("00ff")
FIXED = re.compile(
    r"(?:(?:new\s+)?[\w$.]+(?:\(\s*\))?\s*\.\s*(?:from|encode|parse)\s*\(\s*)?"
    r"(['\"])[^'\"(]*\1\s*(?:,\s*['\"][^'\"]*['\"]\s*)?\)?"
)
# Characters read for one argument list, and brackets and commas read per file, so hostile files stay fast.
MAX_READ = 2000
MAX_SEARCHED = 300_000


class _Reader:
    """Reads argument lists, objects and constants from plain_js() output."""

    def __init__(self, code: str) -> None:
        self.code, self.searched, self.constants = code, 0, {}
        for match in ASSIGNED.finditer(code):
            self.constants[match.group(1)] = -1 if match.group(1) in self.constants else match.end()
        for match in re.finditer(r"\bfunction\s+([\w$]+)", code):
            self.constants.setdefault(match.group(1), match.start())
        for match in WRITTEN.finditer(code):
            before, name, chain, after = match.groups()
            if before or after and (chain or after != "="):  # the first value no longer holds
                self.constants[name] = -1
        for match in PARAMETERS.finditer(code):
            for name in (match.group(2) or match.group(3) or "").split(","):
                if "=" not in name and not match.group(1):  # a parameter with a default counts with it
                    self.constants[name.split(":")[0].strip(" ?\n")] = -1

    def pieces(self, start: int, one_value: bool = False, text: str = "") -> list:
        """Texts between top-level commas, up to the closing bracket; or only the value that starts here."""
        code, found, depth, begin, quoted = text or self.code, [], 0, start, ""
        for match in MARK.finditer(code, start, start + MAX_READ):
            self.searched += 1
            if self.searched > MAX_SEARCHED:
                return []
            char = match.group()
            if quoted:
                quoted = "" if char == quoted else quoted
            elif char in "'\"":
                quoted = char
            elif char in "([{":
                depth += 1
            elif char in ")]}":
                depth -= 1
                if depth < 0:
                    return found + [code[begin : match.start()].strip()]
            elif not depth and (char == "," or one_value and (char == ";" or code[begin : match.start()].strip())):
                found.append(code[begin : match.start()].strip())
                begin = match.end()
                if one_value:
                    return found
        return found + [code[begin:].strip()] if start + MAX_READ >= len(code) else []

    def follow(self, text: str) -> str:
        """The value behind a name; "" if it is not known."""
        for _ in range(5):
            text = re.sub(r"\s+as\s+[\w$.]+\s*\Z", "", text)
            if not re.fullmatch(r"[A-Za-z_$][\w$]*", text):
                return text
            start = self.constants.get(text, -1)
            text = (self.pieces(start, one_value=True) or [""])[0] if start >= 0 else ""
        return ""

    def number(self, text: str) -> int:
        """600_000, 6e5, 2 ** 14, 1 << 14, 100 * 1000 or a name for one; None if it is not known."""
        text = self.follow(text)
        parts = re.fullmatch(r"([\w$]+)\s*(\*\*|<<|\*)\s*([\w$]+)", text)
        if parts:
            left, right = (self._plain(self.follow(part)) for part in (parts.group(1), parts.group(3)))
            sign = parts.group(2)
            if left is None or right is None or sign != "*" and right > 40 or left > 2**40:
                return None
            if sign == "<<":  # 32 bits, as in JavaScript
                return (left << right % 32) % 2**32
            return left * right if sign == "*" else left**right
        return self._plain(text)

    @staticmethod
    def _plain(text: str) -> int:
        match = NUMBER.fullmatch(text)
        return int(match.group(1).replace("_", "")[:15]) * 10 ** int(match.group(2) or 0) if match else None

    def options(self, text: str) -> dict:
        """{iterations: "1000", ...} for an object literal or a name for one; None if it cannot be read."""
        text = self.follow(text)
        if not text.startswith("{") or "..." in text:
            return None
        found = {}
        for piece in self.pieces(1, text=text):
            name, colon, value = piece.partition(":")
            found[name.strip(" '\"\n")] = value.strip() if colon else name.strip()
        return found

    def salt(self, text: str) -> list:
        """[(severity, message)] for a salt."""
        text = self.follow(text)
        made = RANDOM.fullmatch(text)
        if made and int(made.group(1)[:9]) < 16:
            return [("low", SHORT_SALT.format(made.group(1)))]
        return [("medium", FIXED_SALT)] if FIXED.fullmatch(text) else []


def _check(problem: Callable, *settings: Any) -> list:
    """What this problem function says, or [] if a setting is not known."""
    return [] if None in settings else problem(*settings)


def _scrypt(read: _Reader, rest: list, sync: bool) -> list:
    """Node's scrypt(password, salt, length, options), scrypt-js and @noble/hashes, from the third argument on."""
    if len(rest) >= 4:  # scrypt-js: N, r, p, length
        return _check(scrypt_problem, *(read.number(text) for text in rest[:3]))
    if not rest:
        return []
    options, third = {}, read.follow(rest[0])
    if third.startswith("{"):
        options = read.options(third)
    elif not third and len(rest) == 1 and not sync:
        return []  # a length for Node, or options for @noble/hashes
    elif len(rest) > 1 and not CALLBACK.match(read.follow(rest[1])):
        options = read.options(rest[1])
    if options is None:
        return []
    names = (("N", "cost", "16384"), ("r", "blockSize", "8"), ("p", "parallelization", "1"))
    return _check(scrypt_problem, *(read.number(options.get(a) or options.get(b) or usual) for a, b, usual in names))


def _problems(read: _Reader, match: re.Match) -> list:
    """[(severity, message)] for one call."""
    pbkdf2, scrypt, crypto_js, bcrypt_hash, bcrypt_salt, _ = match.groups()
    arguments = read.pieces(match.end())
    if any(text.startswith("...") for text in arguments):
        return []  # the positions of the others are not known
    if bcrypt_salt:
        return _check(bcrypt_problem, read.number(arguments[0])) if arguments else []
    if len(arguments) < 2:
        return []
    password, second, *rest = arguments
    salt = read.salt(second)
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
            return read.salt(rest[0]) + _check(pbkdf2_problem, read.number(count), password)
        if len(rest) == 2 and read.number(rest[0]) is None:
            return []  # Node or @noble/hashes: the salt could be either argument
        hash_name = read.follow(rest[2]) if len(rest) > 2 else ""
        return salt + (_check(pbkdf2_problem, read.number(rest[0]), hash_name) if rest else [])
    options = read.options(second) or {}
    found = read.salt(options.get("salt", ""))
    if {"memoryCost", "timeCost"} & set(options):
        costs = options.get("memoryCost", "65536"), options.get("timeCost", "3")
        found += _check(argon2_problem, *map(read.number, costs))
    return found


@rule("KS007")
def ks007_weak_kdf(name: str, language: str, text: str) -> Iterator[Finding]:
    """PBKDF2, scrypt, bcrypt or Argon2 with a low cost or a fixed salt (JS/TS)."""
    if language not in ("javascript", "typescript") or TEST_FILE.search(name):
        return
    if not re.search(r"pbkdf2|scrypt|bcrypt|argon2|genSalt", text, re.I):
        return
    code = plain_js(text)
    read = _Reader(code)
    found = [(match.start(), _problems(read, match)) for match in CALL.finditer(code)]
    for match in WEB_CRYPTO.finditer(code):
        options = read.options("{" + ", ".join(read.pieces(match.end())) + "}") or {}
        cost = _check(pbkdf2_problem, read.number(options.get("iterations", "")), options.get("hash", ""))
        found.append((match.start(), read.salt(options.get("salt", "")) + cost))
    lines, starts = line_index(text)
    by_line = {}
    for offset, problems in found:
        if problems:
            by_line.setdefault(bisect.bisect_right(starts, offset), []).extend(problems)
    for line, problems in sorted(by_line.items()):
        severity, message = worst(problems)
        yield Finding("KS007", severity, name, line, message, snippet_at(lines, line))
