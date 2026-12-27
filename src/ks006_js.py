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
MAX_SIDE = 400  # characters read on each side of a comparison
MAX_SEARCHED = 5_000_000  # characters read per file, so hostile files stay fast
# const name = ..., let name: string = ...
ASSIGNED = re.compile(r"\b(?:const|let|var)\s+([\w$]+)\s*(?::[^=;,(){}]{1,60})?=(?![=>])\s*")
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
    depth, i, quoted = 0, start, ""
    while 0 <= i < len(code) and abs(i - start) < MAX_SIDE:
        char = code[i]
        if quoted:
            quoted = "" if char == quoted else quoted
        elif char in "'\"":
            quoted = char
        elif char in opened:
            depth += 1
        elif char in closed:
            depth -= 1
            if depth < 0:
                break
        elif char == "\n" and not depth:
            # without semicolons a line end closes the operand, unless the next line goes on with .method()
            read = code[start:i] if step > 0 else code[i + 1 : start + 1]
            if read.strip() and not code[i + 1 : i + MAX_SIDE].lstrip().startswith((".", "?.")):
                break
        elif not depth and (char in ";,&|:=<>!" or char == "?" and code[i + 1 : i + 2] != "."):
            break
        i += step
    side = code[start:i] if step > 0 else code[i + 1 : start]
    return re.sub(r"\A\s*(?:return|await|case)\b", "", side)


def _names(side: str) -> list:
    """[apiKey] for apiKey, user.apiKey, body['apiKey'], headers.get('apiKey') and `Bearer ${apiKey}`."""
    while True:
        shorter = SAME_VALUE.sub("", side)
        if shorter == side:
            break
        side = shorter
    side = side.strip().rstrip("!")
    quoted = NAMED_IN_QUOTES.search(side)
    if quoted:
        return [quoted.group(2)]
    if side[:1] in ("'", '"'):  # a template literal: its ${...} are in round brackets here
        return [name for part in re.findall(r"\(([^()]*)\)", side) for name in re.findall(r"([\w$]+)!?\s*\Z", part)]
    return re.findall(r"([\w$]+)\s*\Z", side)


def _is_mac(side: str, macs: set) -> bool:
    """Is this value an HMAC made in this file?"""
    side = side.strip()
    if side[:1] in ("'", '"'):
        return any(_is_mac(part, macs) for part in re.findall(r"\(((?:[^()]|\([^()]*\))*)\)", side))
    side = re.sub(r"\A(?:Buffer\s*\.\s*from\s*\(\s*)", "", side)
    first = re.match(r"([\w$]+)\s*(?:\Z|[,)]|\??\.\s*(?:digest|toString|update|toLowerCase|slice)\b)", side)
    return bool(MAKES_MAC.match(side) or first and first.group(1) in macs)


def _is_plain(side: str) -> bool:
    """A literal, or a constant such as Method.PLAIN: nothing to learn from how long the comparison takes."""
    constant = re.fullmatch(r"\s*(?:[\w$]+\s*\.\s*)*([A-Z][A-Z0-9_]*)\s*", side)
    return bool(PLAIN.match(side) or constant and not must_hide_timing(constant.group(1), False))


@rule("KS006")
def ks006_timing(name: str, language: str, text: str) -> Iterator[Finding]:
    """An HMAC, token, key or signature compared with === (JS/TS)."""
    if language not in ("javascript", "typescript") or TEST_FILE.search(name) or not SECRET_WORD.search(text):
        return
    code = plain_js(text)
    uses_hmac = "hmac" in code.lower()
    macs = set()
    for match in ASSIGNED.finditer(code) if uses_hmac else ():
        if _is_mac(code[match.end() : match.end() + MAX_SIDE], macs):
            macs.add(match.group(1))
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
        if _is_plain(left) or _is_plain(right) or CHANGES.match(left) and CHANGES.match(right):
            continue
        made_here = [_is_mac(side, macs) for side in (left, right)]
        if all(made_here):
            continue  # making an HMAC of both values first is a safe way to compare them
        if any(made_here):
            what = "an HMAC"
        elif any(must_hide_timing(part, uses_hmac) for part in _names(left) + _names(right)):
            what = "a secret"
        else:
            continue
        line = bisect.bisect_right(starts, match.start())
        if line not in reported:
            reported.add(line)
            yield Finding("KS006", "medium", name, line, what + UNSAFE.format(match.group()), snippet_at(lines, line))
