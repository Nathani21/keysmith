"""KS009 for JavaScript and TypeScript: JWTs accepted without a proper check, or made to last for ever."""

import bisect
import re
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from js_mask import plain_js
from js_values import Reader
from skipped_paths import TEST_FILE

NOT_CHECKED = "this reads the token without checking its signature, so anyone can write one; use {}"
UNSIGNED = "none means no signature, so anyone can write a token; use HS256, RS256 or EdDSA"
TOKEN_CHOOSES = "the token itself chooses how it is checked; name the algorithm in the code"
MIXED = "HS and public-key algorithms together let the public key sign tokens; allow one"
NEVER_EXPIRES = "this token never expires, so a stolen one works for ever; set {}"
EXPIRY_IGNORED = "expired tokens are accepted, so a stolen one works for ever; keep the check on"
RANK = ("high", "medium")

# import jwt, { sign, verify as check } from "jsonwebtoken"; const jwt = require("jsonwebtoken")
IMPORT = re.compile(r"(?:\bfrom\s*|=\s*(?:await\s+)?(?:require|import)\s*\(\s*)(['\"])(?:jsonwebtoken|jose(?:/[\w/]+)?)\1")
# what stands before it
CLAUSE = re.compile(r"(?:\b(?:import|const|let|var)\s|,)([^;'\"=()]*)\Z")
ALGORITHMS = re.compile(r"\balgorithms?['\"]?\s*:\s*(\[[^\[\]]{0,300}(?:\[[^\[\]]{0,60}\][^\[\]]{0,300})?\]|['\"][\w ]{0,20}['\"]|[\w$]+)")
NAMES = re.compile(r"['\"](?!alg\b)([A-Za-z]{2,5}\d{0,3}[A-Z]?)['\"]")
FROM_TOKEN = re.compile(r"header\w{0,20}\s*(?:\(\s*[\w$.]{1,60}\s*\)\s*)?(?:[?!]\s*)?(?:\.\s*)?(?:alg\b|\[\s*['\"]alg['\"])", re.I)
# const { alg } = x.header
TAKEN_ALG = re.compile(r"\{[^{}]{0,200}\balg\b[^{}]{0,200}\}\s*=\s*[^;\n]{0,100}header", re.I)
IGNORES_EXPIRY = re.compile(r"(?<![\w$.])ignoreExpiration['\"]?\s*:\s*(?:true|!0)\b")
# const { sign, verify } = jwt
UNPACKED = re.compile(r"\{([^{}]{0,300})\}\s*=\s*([\w$]+)")
CHECKS = re.compile(r"\b(jwtVerify|compactVerify|verify\w{0,40}(?:Token|JWT|Jwt))\s*\(")
# the file's own verifyToken: it may only decode, so calling it proves nothing
DECLARED = re.compile(
    r"\bfunction\s+(\w+)|\b(verify\w*)\s*(?:=(?![=>])|:|\([^(){}]{0,200}\)\s*(?::[^{};()]{0,60})?\{)"
)
CALLBACK = re.compile(r"(?:async\s*)?(?:\([^()]*\)\s*(?::[^=()]{0,60})?=>|function\b|[\w$]+\s*=>)")


def _imported(code: str) -> tuple:
    """(names for the whole jsonwebtoken or jose module, {local name: function}) in this file."""
    modules, functions, lists = set(), {}, []
    for match in IMPORT.finditer(code):
        before = CLAUSE.search(code[max(0, match.start() - 300) : match.start()])
        clause = before.group(1) if before else ""
        lists += re.findall(r"\{([^{}]*)\}", clause)
        modules.update(re.findall(r"[\w$]+", re.sub(r"\{[^{}]*\}|\bas\b|\btype\b", " ", clause)))
    lists += [match.group(1) for match in UNPACKED.finditer(code) if match.group(2) in modules]
    for item in ",".join(lists).split(","):
        parts = re.findall(r"[\w$]+", re.sub(r"\bas\b|\btype\b", " ", item))
        if parts:
            functions[parts[-1]] = parts[0]
    return modules, functions


def _bare(text: str) -> str:
    """({ a: 1 }) without the brackets around it."""
    return text[1:-1].strip() if text.startswith("(") and text.endswith(")") else text


def _sign_problem(read: Reader, start: int, how: str) -> list:
    """sign(payload, key, options), sign.call(this, payload, ...) or sign.apply(this, [payload, ...]) without an expiry."""
    arguments = read.pieces(start)
    if how:
        arguments = arguments[1:]
    if how == "apply":
        arguments = read.pieces(1, text=arguments[0]) if arguments and arguments[0][:1] == "[" else []
    if len(arguments) < 2 or any(text.startswith("...") for text in arguments):
        return []
    claims = read.options(_bare(arguments[0]))
    alone = len(arguments) < 3 or CALLBACK.match(arguments[2])
    options = {} if alone else read.options(_bare(arguments[2]))
    if claims is None or options is None or "exp" in claims or "expiresIn" in options:
        return []
    return [("medium", NEVER_EXPIRES.format("expiresIn"))]


def _is_signed(code: str, start: int, end: int) -> bool:
    """Does the code after "new SignJWT(" reach .sign( before setExpirationTime or the next statement? One pass."""
    grouped = re.search(r"(?:^|[^\w$ )\].>!]|=>|\b(?:await|return)) *\( *new \Z", code[max(0, start - 40) : start])
    depth, nested = 1, 0
    for match in re.finditer(r"[(){};,]|&&|\|\||\?(?!\.)|\.\s*sign\s*\(|\bnew\s+(?:\w+\.)?SignJWT\b|\bsetExpirationTime\b", code[end : end + 1500]):
        found = match.group()
        nested += found[0] == "n"
        if nested > 3 or not depth and found not in "(){}":
            return found[0] == "."
        depth += (found[-1] in "({") - (found in ")}")
        if depth < 0 and not grouped:
            break
        if depth < 0:
            depth = grouped = 0
    return False


def _jose_problem(read: Reader, match: re.Match) -> list:
    """new SignJWT(claims)...sign(key) without an expiry."""
    arguments = read.pieces(match.end())
    if not arguments or not _is_signed(read.code, match.start(), match.end()):
        return []
    claims = read.options(_bare(arguments[0])) if arguments[0] else {}
    return [] if claims is None or "exp" in claims else [("medium", NEVER_EXPIRES.format("setExpirationTime()"))]


@rule("KS009")
def ks009_jwt(name: str, language: str, text: str) -> Iterator[Finding]:
    """A JWT that is not checked properly, or never expires (JS/TS)."""
    known = language in ("javascript", "typescript") and re.search(r"jwt|jsonweb|['\"]jose['\"]", text, re.I)
    if not known or TEST_FILE.search(name):
        return
    code = plain_js(text)
    read, (modules, functions) = Reader(code), _imported(code)
    called = "|".join(map(re.escape, sorted(modules))) or "(?!)"
    alone = "|".join(map(re.escape, sorted(functions))) or "(?!)"
    calls = [
        (match, match.group(1) or functions[match.group(2)])
        for match in re.finditer(
            rf"(?<![\w$.])(?:(?:{called})\s*\.\s*([\w$]+)|({alone}))\s*(?:<[^<>()]{{0,80}}>\s*)?(?:(?:\.\s*(call|apply)\s*)?\(|\.)", code
        )
    ]
    own = {match.group(1) or match.group(2) for match in DECLARED.finditer(code)}
    verified = (
        any(function[-6:].lower() == "verify" and match.group()[-1] == "(" for match, function in calls)
        or any(match.group(1) not in own for match in CHECKS.finditer(code))
        or re.search(rf"\bpromisify\s*(?:<[^<>()]{{0,80}}>\s*)?\(\s*(?:(?:{called})\s*\.\s*)?verify\b", code)
    )
    token_alg = "header.alg" * bool(TAKEN_ALG.search(code))
    found = []
    for match in ALGORITHMS.finditer(code):
        value = read.follow(match.group(1))
        for item in re.findall(r"(?<![\w$.])[\w$]+(?![\w$]|\s*[.(])", re.sub(r"'[^']*'|\"[^\"]*\"", "", value)):
            value += " " + (read.follow(item) or token_alg * (item == "alg"))
        given = {algorithm.upper() for algorithm in NAMES.findall(value)}
        if "NONE" in given:
            found.append((match.start(), [("high", UNSIGNED)]))
        elif FROM_TOKEN.search(value):
            found.append((match.start(), [("high", TOKEN_CHOOSES)]))
        elif len({algorithm.startswith("HS") for algorithm in given}) == 2:
            found.append((match.start(), [("medium", MIXED)]))
    found += [(match.start(), [("medium", EXPIRY_IGNORED)]) for match in IGNORES_EXPIRY.finditer(code)]
    for match, function in calls:
        problems = []
        if function == "UnsecuredJWT":
            problems = [("high", UNSIGNED)]
        elif match.group()[-1] != "(":
            continue
        elif function == "sign":
            problems = _sign_problem(read, match.end(), match.group(3))
        elif function == "SignJWT":
            problems = _jose_problem(read, match)
        elif function in ("decode", "decodeJwt") and not verified:
            problems = [("medium", NOT_CHECKED.format("jwt.verify" if function == "decode" else "jwtVerify"))]
        found.append((match.start(), problems))
    lines, starts = line_index(text)
    by_line = {}
    for offset, problems in found:
        for severity, message in problems:
            by_line.setdefault(bisect.bisect_right(starts, offset), []).append((RANK.index(severity), message))
    for line, problems in sorted(by_line.items()):
        rank, message = min(problems)
        yield Finding("KS009", RANK[rank], name, line, message, snippet_at(lines, line))
