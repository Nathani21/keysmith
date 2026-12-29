"""KS009 for JavaScript and TypeScript: JWTs accepted without a proper check, or made to last for ever."""

import bisect
import re
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from js_mask import plain_js
from js_values import Reader
from skipped_paths import TEST_FILE

NOT_CHECKED = "this reads the token without checking its signature, so anyone can write their own; use {} instead"
UNSIGNED = "the none algorithm means no signature, so anyone can write their own token; use HS256, RS256 or EdDSA"
TOKEN_CHOOSES = "the token itself chooses how it is checked; write the algorithm you expect in the code"
MIXED = "shared-secret (HS) and public-key algorithms are accepted together, so the public key can sign tokens; allow one"
NEVER_EXPIRES = "this token never expires, so a stolen one works for ever; set {}"
EXPIRY_IGNORED = "expired tokens are accepted, so a stolen one works for ever; keep the check on"
RANK = ("high", "medium")

# import jwt, { sign, verify as check } from "jsonwebtoken"; const jwt = require("jsonwebtoken")
IMPORT = re.compile(r"(?:\bfrom\s*|=\s*(?:await\s+)?(?:require|import)\s*\(\s*)(['\"])jsonwebtoken\1")
CLAUSE = re.compile(r"(?:\b(?:import|const|let|var)\s|,)([^;'\"=()]*)\Z")  # what stands before it
ALGORITHMS = re.compile(r"\balgorithms?['\"]?\s*:\s*(\[[^\[\]]{0,300}(?:\[[^\[\]]{0,60}\][^\[\]]{0,300})?\]|['\"][\w ]{0,20}['\"]|[\w$]+)")
NAMES = re.compile(r"['\"]([A-Za-z]{2,5}\d{0,3}[A-Z]?)['\"]")
FROM_TOKEN = re.compile(r"header\w{0,20}\s*(?:\(\s*[\w$.]{1,60}\s*\))?\s*[?!]?\s*(?:\.\s*)?(?:alg\b|\[\s*['\"]alg['\"])", re.I)
TAKEN_ALG = re.compile(r"\{[^{}]{0,200}\balg\b[^{}]{0,200}\}\s*=\s*[^;\n]{0,100}header", re.I)  # const { alg } = x.header
IGNORES_EXPIRY = re.compile(r"(?<![\w$.])ignoreExpiration['\"]?\s*:\s*(?:true|!0)\b")
CHECKS = re.compile(r"\b(?:jwtVerify|compactVerify)\b|\bverify\w{0,40}(?:Token|JWT|Jwt)\b")
JOSE = re.compile(r"\b(?:(decodeJwt)\s*\(|(UnsecuredJWT)\s*(?:\(|\.)|new\s+(SignJWT)\s*\()")
JOSE_IMPORT = re.compile(r"(['\"])jose\1")


def _imported(code: str) -> tuple:
    """(names for the whole jsonwebtoken module, {local name: function}) in this file."""
    modules, functions = set(), {}
    for match in IMPORT.finditer(code):
        before = CLAUSE.search(code[max(0, match.start() - 300) : match.start()])
        clause = before.group(1) if before else ""
        braces = re.search(r"\{([^{}]*)\}", clause)
        for item in braces.group(1).split(",") if braces else ():
            parts = re.findall(r"[\w$]+", re.sub(r"\bas\b|\btype\b", " ", item))
            if parts:
                functions[parts[-1]] = parts[0]
        modules.update(re.findall(r"[\w$]+", re.sub(r"\{[^{}]*\}|\bas\b|\btype\b", " ", clause)))
    return modules, functions


def _sign_problem(read: Reader, start: int) -> list:
    """sign(payload, key, options) without an expiry."""
    arguments = read.pieces(start)
    if len(arguments) < 2 or any(text.startswith("...") for text in arguments):
        return []
    claims = read.options(arguments[0])
    if len(arguments) > 2 and not re.match(r"(?:async\s*)?(?:\(|function\b|[\w$]+\s*=>)", arguments[2]):
        options = read.options(arguments[2])
    else:
        options = {}
    if claims is None or options is None or "exp" in claims or "expiresIn" in options:
        return []
    return [("medium", NEVER_EXPIRES.format("expiresIn"))]


def _jose_problem(read: Reader, match: re.Match, verified: bool) -> list:
    decode, unsecured, _ = match.groups()
    if unsecured:
        return [("high", UNSIGNED)]
    if decode:
        return [] if verified else [("medium", NOT_CHECKED.format("jwtVerify"))]
    chain = read.code[match.start() : match.start() + 1500]
    end = re.search(r"\.\s*sign\s*\(", chain)
    if not end or "setExpirationTime" in chain[: end.start()]:
        return []
    arguments = read.pieces(match.end())
    claims = read.options(arguments[0]) if arguments and arguments[0] else {}
    if claims is None or "exp" in claims:
        return []
    return [("medium", NEVER_EXPIRES.format("setExpirationTime()"))]


@rule("KS009")
def ks009_jwt(name: str, language: str, text: str) -> Iterator[Finding]:
    """A JWT that is not checked properly, or never expires (JS/TS)."""
    if language not in ("javascript", "typescript") or TEST_FILE.search(name):
        return
    if not re.search(r"jwt|jsonwebtoken|['\"]jose['\"]", text, re.I):
        return
    code = plain_js(text)
    read, (modules, functions) = Reader(code), _imported(code)
    called = "|".join(map(re.escape, sorted(modules))) or "(?!)"
    alone = "|".join(map(re.escape, sorted(functions))) or "(?!)"
    verified = "verify" in functions.values() or CHECKS.search(code) or re.search(
        rf"\b(?:{called})\s*\.\s*verify\b", code
    )
    token_alg = "header.alg" if TAKEN_ALG.search(code) else ""
    found = []  # (offset, [(severity, message)])
    for match in ALGORITHMS.finditer(code):
        value = read.follow(match.group(1))
        given = {algorithm.upper() for algorithm in NAMES.findall(value)}
        for item in re.findall(r"[\w$]+", value) if not given else ():
            value += " " + (read.follow(item) or (token_alg if item == "alg" else ""))
        given |= {algorithm.upper() for algorithm in NAMES.findall(value) if algorithm.lower() != "alg"}
        if "NONE" in given:
            found.append((match.start(), [("high", UNSIGNED)]))
        elif FROM_TOKEN.search(value):
            found.append((match.start(), [("high", TOKEN_CHOOSES)]))
        elif len({algorithm.startswith("HS") for algorithm in given}) == 2:
            found.append((match.start(), [("medium", MIXED)]))
    for match in IGNORES_EXPIRY.finditer(code):
        found.append((match.start(), [("medium", EXPIRY_IGNORED)]))
    if modules or functions:
        for match in re.finditer(
            rf"(?<![\w$.])(?:(?:{called})\s*\.\s*(sign|decode)|({alone}))\s*(?:<[^<>()]{{0,80}}>\s*)?\(", code
        ):
            function = match.group(1) or functions[match.group(2)]
            if function == "sign":
                found.append((match.start(), _sign_problem(read, match.end())))
            elif function == "decode" and not verified:
                found.append((match.start(), [("medium", NOT_CHECKED.format("jwt.verify"))]))
    if JOSE_IMPORT.search(code):
        found += [(match.start(), _jose_problem(read, match, verified)) for match in JOSE.finditer(code)]
    lines, starts = line_index(text)
    by_line = {}
    for offset, problems in found:
        for severity, message in problems:
            by_line.setdefault(bisect.bisect_right(starts, offset), []).append((RANK.index(severity), message))
    for line, problems in sorted(by_line.items()):
        rank, message = min(problems)
        yield Finding("KS009", RANK[rank], name, line, message, snippet_at(lines, line))
