"""KS007 for JavaScript and TypeScript: password hashing that is too fast, or has a fixed salt."""

import bisect
import re
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from js_mask import plain_js
from kdf_costs import (
    FIXED_SALT, SHORT_SALT, argon2_problem, bcrypt_problem, pbkdf2_problem, scrypt_problem, worst,
)
from skipped_paths import TEST_FILE

CRYPTO_JS_DEFAULT = "PBKDF2 without iterations: crypto-js before 4.2 runs only 1; set iterations to 600,000 with SHA256"
CALL = re.compile(
    r"(?<!function )\b(?:(pbkdf2(?:Sync|Async)?)|(scrypt(?:Sync|Async)?)|(PBKDF2)|bcrypt(?:js)?\s*\.\s*(hash(?:Sync)?)"
    r"|(genSalt(?:Sync)?)|argon2\s*\.\s*(hash))\s*\("
)
WEB_CRYPTO = re.compile(r"\{(?=[^{}]{0,400}?\bname\s*:\s*['\"]PBKDF2['\"])")
ASSIGNED = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?::[^=;,(){}]{1,60})?=(?![=>])\s*")
PARAMETERS = re.compile(r"\(([^()]{0,300})\)\s*(?::[^=;{()]{0,60})?(?:=>|\{)|(?<![\w$])([\w$]+)\s*=>")
MARK = re.compile(r"[()\[\]{}'\",;\n]")
NUMBER = re.compile(r"(\d[\d_]*)(?:e(\d))?")
RANDOM = re.compile(r"(?:[\w$]+\s*\.\s*)*randomBytes(?:Sync)?\s*\(\s*(\d+)\s*\)")
FIXED = re.compile(
    r"(?:(?:Buffer\s*\.\s*from|new\s+TextEncoder\(\s*\)\s*\.\s*encode|[\w$.]+\s*\.\s*(?:parse|encode))\s*\(\s*)?"
    r"(['\"])[^'\"(]*\1"
)
MAX_READ = 2000  # characters read for one argument list
MAX_SEARCHED = 300_000  # brackets and commas read per file, so hostile files stay fast


class _Reader:
    """Reads argument lists, objects and constants from plain_js() output."""

    def __init__(self, code: str) -> None:
        self.code, self.searched, self.constants = code, 0, {}
        for match in ASSIGNED.finditer(code):
            self.constants[match.group(1)] = -1 if match.group(1) in self.constants else match.end()
        for match in PARAMETERS.finditer(code):
            for name in (match.group(1) or match.group(2) or "").split(","):
                if "=" not in name:  # a parameter with a default counts with it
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
            if left is None or right is None or parts.group(2) != "*" and right > 40 or left > 2**40:
                return None
            return {"**": lambda: left**right, "<<": lambda: left << right, "*": lambda: left * right}[parts.group(2)]()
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
        made = RANDOM.match(text)
        if made and int(made.group(1)[:9]) < 16:
            return [("low", SHORT_SALT.format(made.group(1)))]
        return [("medium", FIXED_SALT)] if FIXED.match(text) else []


def _scrypt(read: _Reader, arguments: list) -> list:
    """Node's scrypt(password, salt, length, options), scrypt-js and @noble/hashes."""
    rest = arguments[2:]
    if len(rest) >= 4:  # scrypt-js: N, r, p, length
        n, r, p = (read.number(text) for text in rest[:3])
        return scrypt_problem(n, r, p) if None not in (n, r, p) else []
    if not rest:
        return []
    options = {}
    if rest[0].startswith("{"):
        options = read.options(rest[0])
    elif len(rest) > 1 and not re.match(r"(?:async\s*)?(?:\(|function\b|[\w$]+\s*=>)", rest[1]):
        options = read.options(rest[1])
    if options is None:
        return []
    n = read.number(options.get("N") or options.get("cost") or "16384")
    r = read.number(options.get("r") or options.get("blockSize") or "8")
    p = read.number(options.get("p") or options.get("parallelization") or "1")
    return scrypt_problem(n, r, p) if None not in (n, r, p) else []


def _problems(read: _Reader, match: re.Match) -> list:
    """[(severity, message)] for one call."""
    arguments = read.pieces(match.end())
    pbkdf2, scrypt, crypto_js, bcrypt_hash, bcrypt_salt, _ = match.groups()
    if bcrypt_salt or bcrypt_hash:
        rounds = read.number(arguments[0 if bcrypt_salt else 1]) if len(arguments) > (0 if bcrypt_salt else 1) else None
        return bcrypt_problem(rounds) if rounds is not None else []
    if len(arguments) < 2:
        return []
    if scrypt:
        return read.salt(arguments[1]) + _scrypt(read, arguments)
    if crypto_js:
        options = read.options(arguments[2]) if len(arguments) > 2 else {}
        if options is None:
            return read.salt(arguments[1])
        if "iterations" not in options:
            return read.salt(arguments[1]) + [("high", CRYPTO_JS_DEFAULT)]
        iterations, hash_name = read.number(options["iterations"]), options.get("hasher", "").rpartition(".")[2]
        return read.salt(arguments[1]) + (pbkdf2_problem(iterations, hash_name) if iterations is not None else [])
    if pbkdf2:
        if len(arguments) == 4 and arguments[3].startswith("{"):  # @noble/hashes: hash, password, salt, { c }
            iterations = read.number((read.options(arguments[3]) or {}).get("c", ""))
            hash_name, salt = arguments[0], arguments[2]
        else:
            iterations = read.number(arguments[2]) if len(arguments) > 2 else None
            hash_name, salt = read.follow(arguments[4]) if len(arguments) > 4 else "", arguments[1]
        return read.salt(salt) + (pbkdf2_problem(iterations, hash_name) if iterations is not None else [])
    options = read.options(arguments[1]) or {}
    if not {"memoryCost", "timeCost"} & set(options):
        return []
    memory, passes = read.number(options.get("memoryCost", "65536")), read.number(options.get("timeCost", "3"))
    return argon2_problem(memory, passes) if None not in (memory, passes) else []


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
        iterations = read.number(options.get("iterations", ""))
        problems = read.salt(options.get("salt", ""))
        if iterations is not None:
            problems += pbkdf2_problem(iterations, options.get("hash", ""))
        found.append((match.start(), problems))
    lines, starts = line_index(text)
    by_line = {}
    for offset, problems in found:
        if problems:
            by_line.setdefault(bisect.bisect_right(starts, offset), []).extend(problems)
    for line, problems in sorted(by_line.items()):
        severity, message = worst(problems)
        yield Finding("KS007", severity, name, line, message, snippet_at(lines, line))
