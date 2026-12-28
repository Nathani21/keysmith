"""KS006 for JavaScript and TypeScript: secrets compared with ===, ==, !== or !=."""

import bisect
import re
from typing import Iterator

from compared_names import must_hide_timing
from core import Finding, line_index, rule, snippet_at
from js_mask import plain_js
from skipped_paths import TEST_FILE

UNSAFE = (  # {} is the operator
    " is compared with {}, which stops at the first difference, so the time it takes can reveal the value; "
    "use crypto.timingSafeEqual()"
)
OPERATOR = re.compile(r"(?<![=!<>])[!=]==?(?![=>])")
SECRET_WORD = re.compile(r"hmac|secret|token|key|passw|passphrase|sig|mac", re.I)
# value! in TypeScript, but not !value or !==
NOT_NULL = re.compile(r"(?<=[\w$)\]])!(?!=)")
# (name) or (name as string)
GROUPED = re.compile(r"\(((?:[^()]|\((?:[^()]|\([^()]*\))*\))*?)(?:\s+as\s+[\w$.]+)?\s*\)")
MARK = re.compile(r"[()\[\]{}'\";,&|:=<>!?\n]")  # all that can end an operand, or hide its end
MAX_SIDE = 400  # characters read on each side of a comparison
MAX_SEARCHED = 1_000_000  # characters read per file, so hostile files stay fast
# const name = ..., let name: string = ..., name = ...
ASSIGNED = re.compile(
    r"\b(?:const|let|var)\s+([\w$]+)\s*(?::[^=;,(){}]{1,60})?=(?![=>])\s*|(?<![\w$.])([\w$]+)\s*=(?![=>])\s*"
)
# (names) => or (names) {, name =>, const { names } =
OTHER_NAMES = re.compile(
    r"\(([^()]{0,300})\)\s*(?::[^=;{()]{0,60})?(?:=>|\{)|(?<![\w$])([\w$]+)\s*=>|[{\[]([^{}\[\]]{0,300})[}\]]\s*=(?![=>])"
)
CONTROL = re.compile(r"\b(?:if|for|while|switch)\s*\Z")
PREFIX = re.compile(r"\A\s*(?:(?:'[^']*'|\"[^\"]*\"|[\w$.]+)\s*\+\s*)+")  # 'sha256=' + ...
MAKES_MAC = re.compile(r"(?:[\w$]+\s*\.\s*)?(?:createHmac|Hmac(?:MD5|SHA\d+|RIPEMD160))\s*\(")
# what is still the same secret in another form
SAME_VALUE = re.compile(
    r"\s*(?:\?\s*)?\.\s*(?:toString|trim|toLowerCase|toUpperCase|digest|slice|replace|update)\s*\([^()]*\)\s*\Z"
)
NAMED_IN_QUOTES = re.compile(r"(?:\b(?:get|header|headers|query|param)\s*\(|\[)\s*(['\"])([^'\"]*)\1\s*[)\]]\s*\Z")
PLAIN = re.compile(
    r"\s*(?:-?\d[\w.]*|null|undefined|true|false|NaN|(['\"])[^'\"(]*\1|typeof\b.*|.*\.\s*length|[\[{].*|)\s*\Z", re.S
)
CHANGES = re.compile(r"\s*(?:prev|previous|next|old|new|other|this)\w*\s*(?:\.\s*(?:props|state)\s*)?\??\.")


def _side(code: str, start: int, step: int) -> str:
    """The operand on one side of an operator: up to a separator that is not inside brackets."""
    opened, closed = ("([{", ")]}") if step > 0 else (")]}", "([{")
    window = code[start : start + MAX_SIDE] if step > 0 else code[max(0, start - MAX_SIDE + 1) : start + 1][::-1]
    depth, end, quoted = 0, len(window), ""
    for match in MARK.finditer(window):
        char, offset = match.group(), match.start()
        after = start + offset * step + 1  # what follows this character in the file
        if quoted:
            quoted = "" if char == quoted else quoted
            continue
        if char in "'\"":
            quoted = char
        elif char in opened:
            depth += 1
        elif char in closed:
            depth -= 1
        elif depth:
            continue
        elif char == "\n":
            # without semicolons a line end closes the operand, unless the next line goes on with .method()
            if not window[:offset].strip() or code[after : after + MAX_SIDE].lstrip().startswith((".", "?.")):
                continue
            depth = -1
        elif char == "!" and NOT_NULL.match(code, after - 1):
            continue
        elif char != "?" or code[after : after + 1] != ".":
            depth = -1
        if depth < 0:
            end = offset
            break
    i = start + end * step
    if step < 0 and code[i : i + 1] == "!" and i >= 0:
        return ""  # !apiKey is true or false, not the key
    side = code[start:i] if step > 0 else code[i + 1 : start + 1]
    return re.sub(r"\A\s*(?:return|await|case)\b", "", side)


def _names(side: str) -> list:
    """[apiKey] for apiKey, user.apiKey, body['apiKey'], headers.get('apiKey') and `Bearer ${apiKey}`."""
    while True:
        side = side.strip().rstrip("!")
        grouped = GROUPED.fullmatch(side)
        shorter = grouped.group(1) if grouped else SAME_VALUE.sub("", side)
        if shorter == side:
            break
        side = shorter
    side = PREFIX.sub("", side, count=1).strip().rstrip("!")
    quoted = NAMED_IN_QUOTES.search(side)
    if quoted:
        return [quoted.group(2)]
    if side[:1] in ("'", '"'):  # a template literal: its ${...} are in round brackets here
        return [name for part in re.findall(r"\(([^()]*)\)", side) for name in re.findall(r"([\w$]+)!?\s*\Z", part)]
    return re.findall(r"([\w$]+)\s*\Z", side)


def _is_mac(side: str, bindings: dict, where: int) -> bool:
    """Is this value an HMAC made in this file, at this offset?"""
    side = re.sub(r"\A\s*(?!\([^()]*\)\s*=>)[\s(]*(?:Buffer\s*\.\s*from\s*\(\s*)?", "", PREFIX.sub("", side, count=1))
    if side[:1] in ("'", '"'):
        return any(_is_mac(part, bindings, where) for part in re.findall(r"\(((?:[^()]|\([^()]*\))*)\)", side))
    if MAKES_MAC.match(side):
        return True
    first = re.match(r"([\w$]+)!?\s*(?:\Z|[,;)\n]|as\b|\??\.\s*(?:digest|toString|update|toLowerCase|slice)\b)", side)
    given = bindings.get(first.group(1), []) if first else []
    before = bisect.bisect_left(given, (where, False))
    return bool(before) and given[before - 1][1]


def _bindings(code: str) -> dict:
    """Name -> [(offset, is it an HMAC?)] for each value or parameter it is given, in order."""
    given = [(match.start(), match.group(1) or match.group(2), match.end()) for match in ASSIGNED.finditer(code)]
    for match in OTHER_NAMES.finditer(code):
        if not CONTROL.search(code[max(0, match.start() - 12) : match.start()]):
            names = re.findall(r"[\w$]+", next(filter(None, match.groups()), ""))
            given += [(match.start(), name, 0) for name in names]
    bindings = {}
    for offset, name, value in sorted(given):
        is_mac = bool(value) and _is_mac(code[value : value + MAX_SIDE], bindings, offset)
        bindings.setdefault(name, []).append((offset, is_mac))
    return bindings


def _is_constant(side: str) -> bool:
    """Method.PLAIN, but not API_KEY."""
    constant = re.fullmatch(r"\s*(?:[\w$]+\s*\.\s*)*([A-Z][A-Z0-9_]*)\s*", side)
    return bool(constant) and not must_hide_timing(constant.group(1), False)


@rule("KS006")
def ks006_timing(name: str, language: str, text: str) -> Iterator[Finding]:
    """An HMAC, token, key or signature compared with === (JS/TS)."""
    if language not in ("javascript", "typescript") or TEST_FILE.search(name) or not SECRET_WORD.search(text):
        return
    code = plain_js(text)
    uses_hmac = "hmac" in code.lower()
    bindings = _bindings(code) if uses_hmac else {}
    macs = {name for name, given in bindings.items() if any(is_mac for _, is_mac in given)}
    lines, starts = line_index(text)
    # only comparisons near a word that matters are read
    names = re.finditer(r"[\w$]+", code)
    words = [match.start() for match in names if match.group() in macs or SECRET_WORD.search(match.group())]
    reported, searched = set(), 0
    for match in OPERATOR.finditer(code):
        near = bisect.bisect_left(words, match.start() - MAX_SIDE)
        if near == len(words) or words[near] > match.end() + MAX_SIDE:
            continue
        left, right = _side(code, match.start() - 1, -1), _side(code, match.end(), 1)
        searched += len(left) + len(right)
        if searched > MAX_SEARCHED:
            break
        if PLAIN.match(left) or PLAIN.match(right) or CHANGES.match(left) and CHANGES.match(right):
            continue
        made_here = [_is_mac(side, bindings, match.start()) for side in (left, right)]
        if all(made_here):
            continue  # making an HMAC of both values first is a safe way to compare them
        if any(made_here):
            what = "an HMAC"
        elif _is_constant(left) or _is_constant(right):
            continue
        elif any(must_hide_timing(part, uses_hmac) for part in _names(left) + _names(right)):
            what = "a secret"
        else:
            continue
        line = bisect.bisect_right(starts, match.start())
        if line not in reported:
            reported.add(line)
            yield Finding("KS006", "medium", name, line, what + UNSAFE.format(match.group()), snippet_at(lines, line))
