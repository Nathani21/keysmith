"""KS002 for JavaScript and TypeScript: tokens, codes, keys and salts made with Math.random()."""

import re
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from js_helpers import line_of
from js_mask import plain_js
from secret_names import in_secret_context

KS002_MESSAGE = "{call} is predictable, so an attacker can guess this value; use crypto.randomBytes or crypto.randomInt"

# Characters of one statement read for names.
MAX_JS_STATEMENT = 500

JS_RANDOM = re.compile(r"(?<![\w$])(?:Math\.random|(?<!\.)_\.(?:random|sampleSize|sample|shuffle))(?=\s*\()")
JS_EVENT = re.compile(rf"({JS_RANDOM.pattern})|[(){{}}\[\];]|\r\n?|\n")
JS_GROUP = re.compile(r"\([^()]*\)|\[[^\[\]]*\]|\{[^{}]*\}")
# Assignment targets and object keys: the last one names the value.
JS_TARGET = re.compile(
    r"([\w$]+)\s*(?::[^=;,(){}?]+)?(?:[+]|\|\||\?\?)?=(?![=>])|(?:^|[{,(])\s*['\"]?([\w$]+)['\"]?\s*:(?!:)"
)
JS_FUNCTION = re.compile(
    r"\bfunction\b\s*(?:\*\s*)?([\w$]+)"
    r"|([\w$]+)['\"]?\s*(?::[^=(]*)?[=:]\s*(?:async\b\s*)?(?:function\b[^(]*|[^=;(]*=>)\s*$"
    r"|^\s*(?:(?:static|async|public|private|protected|export|default|override|get)\s+)*[*#]?([\w$]+)\s*(?::[^=]*)?$"
)
# setTimeout(retry, Math.random() * 500), Math.random() < 0.1: not stored.
JS_TIMER = re.compile(r"\b(?:setTimeout|setInterval|sleep|delay|wait)\s*\([^()]*$")
JS_COMPARED = re.compile(r"(?:\s*\(\s*\))?\s*[<>]")
JS_KEYWORDS = frozenset({"if", "for", "while", "switch", "catch", "else", "do", "try", "finally", "return", "with"})


def _statement_starts(code: str) -> set:
    """Offsets of lines that begin a new statement even without a semicolon before them."""
    begins, last = set(), ""
    lines, starts = line_index(code)
    for line, start in zip(lines, starts):
        line = line.strip()
        if line:
            if last not in tuple("=+-*/(,[?:&|.<>!") and line[0] not in ".?:+-*/)]&|=":
                begins.add(start)
            last = line[-1]
    return begins


def _tidy(piece: str) -> str:
    """One statement up to a point, without finished (...), [...] and {...} groups."""
    piece = re.sub(r"\[\s*['\"]([\w$]+)['\"]\s*\]", r".\1", piece[-MAX_JS_STATEMENT:])
    count = 1
    while count:
        piece, count = JS_GROUP.subn(" ", piece)
    return piece


def _names_in(piece: str) -> tuple:
    """(what the value is stored under, name of the function this piece declares), '' if none."""
    declared = JS_FUNCTION.search(piece)
    function = next(filter(None, declared.groups()), "") if declared else ""
    if function in JS_KEYWORDS:
        function = ""
    targets = [a or b for a, b in JS_TARGET.findall(piece)]
    target = targets[-1] if targets else ""
    return ("" if target == function else target), function


@rule("KS002")
def ks002_insecure_randomness(name: str, language: str, text: str) -> Iterator[Finding]:
    """Math.random() used to make a token, code, key, salt or password (JS/TS)."""
    if language not in ("javascript", "typescript") or not JS_RANDOM.search(text):
        return
    code = plain_js(text)
    begins = _statement_starts(code)
    lines, starts = line_index(text)
    start, seen = 0, set()
    stack = []  # open brackets: (bracket, start of its statement, name stored under, function)
    for match in JS_EVENT.finditer(code):
        found, call = match.group(), match.group(1)
        if call:
            line = line_of(starts, match.start())
            piece = _tidy(code[start : match.start()])
            if line in seen or JS_TIMER.search(piece) or JS_COMPARED.match(code, match.end()):
                continue
            target, function = _names_in(piece)
            if stack and not function:
                target, function = target or stack[-1][2], stack[-1][3]
            if in_secret_context([target] if target else [], function):
                seen.add(line)
                yield Finding("KS002", "high", name, line,
                              KS002_MESSAGE.format(call=call.rstrip(" (") + "()"), snippet_at(lines, line))
        elif found in "([{":
            target, function = stack[-1][2:] if stack else ("", "")
            header = code[start : match.start()] if found == "{" else ""
            if header and not header.isspace():
                own, declared = _names_in(_tidy(header))
                target, function = (own, declared) if declared else (own or target, function)
            stack.append((found, start, target, function))
            if found == "{":
                start = match.end()
        elif found in ")]}":
            if stack and stack[-1][0] + found in ("()", "[]", "{}"):
                start = stack.pop()[1]
        elif not (stack and stack[-1][0] in "([") and (found == ";" or match.end() in begins):
            start = match.end()
