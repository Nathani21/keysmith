"""KS002 for JavaScript and TypeScript: tokens, codes, keys and salts made with Math.random()."""

import re
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from js_helpers import line_of
from secret_names import in_secret_context

KS002_MESSAGE = "{call} is predictable, so an attacker can guess this value; use crypto.randomBytes or crypto.randomInt"

# Longest piece of one statement read for names, in characters.
MAX_JS_STATEMENT = 500

JS_TEMPLATE = re.compile(r"\\.|`|\$\{", re.S)
JS_SKIP = re.compile(r"//[^\n\r]*|/\*.*?(?:\*/|\Z)|'(?:\\.|[^'\\\n\r])*'?|\"(?:\\.|[^\"\\\n\r])*\"?|`|[{}]"
    r"|/(?:\\.|\[(?:\\.|[^\]\\\n\r]){0,200}\]|[^/\\\[\n\r]){1,200}/", re.S)
# What comes before a regex literal; after a name, number or closing bracket, "/" divides.
JS_BEFORE_REGEX = re.compile(r"(?:^|[(,=:\[!&|?;+*%~^-]|=>|\b(?:return|typeof|case))\s*\Z")
JS_RANDOM = re.compile(r"(?<![\w$])(?:Math\.random|(?<!\.)_\.(?:random|sampleSize|sample|shuffle))(?=\s*\()")
JS_EVENT = re.compile(rf"({JS_RANDOM.pattern})|[(){{}}\[\];]|\r\n?|\n")
JS_GROUP = re.compile(r"\([^()]*\)|\[[^\[\]]*\]|\{[^{}]*\}")
# An assignment target or an object key: the last one before a value names it.
JS_TARGET = re.compile(
    r"([\w$]+)\s*(?::[^=;,(){}?]+)?(?:[+]|\|\||\?\?)?=(?![=>])|(?:^|[{,(])\s*['\"]?([\w$]+)['\"]?\s*:(?!:)"
)
JS_FUNCTION = re.compile(
    r"\bfunction\b\s*\*?\s*([\w$]+)"
    r"|([\w$]+)['\"]?\s*(?::[^=(]*)?[=:]\s*(?:async\b\s*)?(?:function\b[^(]*|[^=;(]*=>)\s*$"
    r"|^\s*(?:(?:static|async|public|private|protected|export|default|override|get)\s+)*[*#]?([\w$]+)\s*(?::[^=]*)?$"
)
# setTimeout(retry, Math.random() * 500) or Math.random() < 0.1: not a stored value.
JS_TIMER = re.compile(r"\b(?:setTimeout|setInterval|sleep|delay|wait)\s*\([^()]*$")
JS_COMPARED = re.compile(r"(?:\s*\(\s*\))?\s*[<>]")
JS_KEYWORDS = frozenset({"if", "for", "while", "switch", "catch", "else", "do", "try", "finally", "return", "with"})


def _blank(text: str, keep: str = "") -> str:
    """Spaces instead of everything but line ends and the kept characters."""
    return re.sub(rf"[^\r\n{keep}]", " ", text)


def plain_js(text: str) -> str:
    """The code with comments, and punctuation inside strings, blanked; offsets unchanged.

    Code in a template literal's ${...} is kept, as if in round brackets.
    """
    out, i = [], 0
    modes = []  # "text" in a template literal, or the brace depth inside its ${...}
    while i < len(text):
        in_template = bool(modes) and modes[-1] == "text"
        match = (JS_TEMPLATE if in_template else JS_SKIP).search(text, i)
        between = text[i : match.start() if match else len(text)]
        out.append(_blank(between, r"\w") if in_template else between)
        if not match:
            break
        found, i = match.group(), match.end()
        if found == "`":
            modes.pop() if in_template else modes.append("text")
            found = "'"
        elif found == "${":
            modes.append(0)
            found = " ("
        elif found == "{" and modes:
            modes[-1] += 1
        elif found == "}" and modes:
            if modes[-1] == 0:
                modes.pop()
                found = ")"
            else:
                modes[-1] -= 1
        elif found[0] in "'\"" and len(found) > 1:
            found = found[0] + _blank(found[1:-1], r"\w") + found[-1]
        elif found[0] == "/" and found[1] not in "/*" and not JS_BEFORE_REGEX.search("".join(out[-3:])[-40:]):
            found, i = "/", match.start() + 1
        elif found[0] in "/\\":
            found = _blank(found)
        out.append(found)
    return "".join(out)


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
