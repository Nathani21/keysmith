"""KS004 for JavaScript and TypeScript: an IV or nonce that is fixed, taken from the key, or reused."""

import bisect
import re
import sys
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from js_helpers import call_arguments, line_of
from js_mask import plain_js
from words import name_parts

NEW_IV = "; make a new random one for every message"
FIXED_IV = "this IV or nonce is always the same" + NEW_IV
KEY_IV = "this IV or nonce is taken from the key, so it repeats" + NEW_IV
REUSED_IV = "this IV or nonce is made once and used for every message; make it inside the function that encrypts"

USES_CIPHERS = re.compile(r"create(?:C|Dec)ipheriv|\bsubtle\b|CryptoJS|crypto\Wjs|\bforge\b|\bsecretbox\b")

# Matched against plain_js() output, where the punctuation in a string is a space.
TEXT = r"(?:'[\w ]+'|\"[\w ]+\")"
NUMBERS = r"\[[\s\dxa-fA-F,]*\]"
FIXED_VALUE = (
    r"(?:Buffer\.alloc\(\s*[\w$.]+\s*(?:,[^()]*)?\)"
    rf"|Buffer\.from\(\s*(?:{TEXT}|{NUMBERS})\s*(?:,\s*{TEXT}\s*)?\)"
    rf"|new\s+Uint8Array\(\s*(?:\d+|[\w$.]*(?:len|size|bytes)\w*|{NUMBERS})\s*\)"
    rf"|(?:[\w$]+\s*\.\s*)*(?:Hex|Utf8|Latin1|Base64)\s*\.\s*parse\(\s*{TEXT}\s*\)"
    r"|'[\w ]{8,}'|\"[\w ]{8,}\")"
    r"(?:\s*\.\s*(?:slice|subarray|fill|repeat|padEnd|padStart|toString)\([^()]*\))*"
)
KEY_VALUE = r"(?:Buffer\.from\(\s*)?([\w$.]+)\s*\.\s*(?:slice|subarray|substring|substr)\([^()]*\)(?:\s*,[^()]*)?\s*\)?"
RANDOM_VALUE = r"(?:[\w$]+\s*\.\s*)*(?:randomBytes\([^()]*\)|getRandomValues\([^()]*\([^()]*\)\s*\)|WordArray\.random\([^()]*\))"
END = r"(?=[ \t]*(?:[;,)}\]\r\n]|as\b|\Z))"
# iv = value, iv: value, const iv: Buffer = value
STORED = re.compile(
    r"(?<![\w$])([\w$]+)['\"]?\s*(?P<sign>:\s*[\w$.<>|\[\] ]{1,60}=|[:=])\s*"
    rf"(?:(?P<fixed>{FIXED_VALUE})|(?P<key>{KEY_VALUE})|(?P<random>{RANDOM_VALUE}))" + END,
    re.I,
)
ARGUMENT = re.compile(rf"\s*(?:(?P<fixed>{FIXED_VALUE})|(?P<key>{KEY_VALUE}|[\w$.]+))\s*\Z", re.I)
# Characters read of one call, and searched per file, so hostile files stay fast.
MAX_CALL, MAX_SEARCHED = 500, 30_000_000
# (a, b) { or => {, but not if (...) {; and data => value, up to the end of the statement.
FUNCTION_HEADER = re.compile(r"(?:=>|\)\s*(?::[^={}()]*)?)\s*\Z")
CONTROL_HEADER = re.compile(r"\b(?:if|for|while|switch|catch|with)\s*\((?:[^()]|\([^()]*\))*\)\s*\Z")
ARROW_VALUE = re.compile(r"=>[ \t]*(?!\s*\{)(?:[^;\n]|\n(?=[\s.)}\]]))+")
DECLARED = re.compile(r"\b(?:const|let|var)\s+\Z")
CIPHER_CALL = re.compile(r"\bcreate(?:C|Dec)ipheriv\s*\(")
GROUP = re.compile(r"\([^()]*\)|\[[^\[\]]*\]|\{[^{}]*\}")


def _is_iv(name: str) -> bool:
    """iv, IV_HEX, staticNonce, initVector; not ivLength."""
    parts = set(name_parts(name))
    vector = "vector" in parts and parts & {"init", "initial", "initialization", "initialisation"}
    return bool(parts & {"iv", "nonce"} or vector) and not parts & {"len", "length", "size", "bytes"}


def _is_key(name: str) -> bool:
    """key, this.secretKey; not keyIv, which is usually derived with a salt."""
    parts = set(name_parts(name.split(".")[-1]))
    return "key" in parts and not parts & {"iv", "nonce"}


def _changes_later(name: str, code: str, block: tuple, fixed_at: set) -> bool:
    """True if its block fills the variable or gives it another value: getRandomValues(iv), iv = other."""
    name = re.escape(name)
    filled = re.compile(
        rf"(?:getRandomValues|randomFill(?:Sync)?|\.copy)\(\s*(?:[\w$]+\.)?{name}\b"
        rf"|(?<![\w$]){name}(?:\.(?:set|write\w*)\(|\[[^\]\n]*\]\s*[-+^|&]?=(?!=))"
    )
    assigned = re.compile(rf"(?<![\w$])(?<!const )(?<!let )(?<!var ){name}\s*=(?![=>])")
    others = (match for match in assigned.finditer(code, *block) if match.start() not in fixed_at)
    return bool(filled.search(code, *block) or next(others, None))


def _third_argument(arguments: str) -> tuple:
    """(offset, text) of the third argument, or (0, '')."""
    flat, count = arguments, 1
    while count:
        flat, count = GROUP.subn(lambda match: "_" * len(match.group()), flat)
    found = re.match(r"[^,]*,[^,]*,([^,]*)", flat)
    return (found.start(1), arguments[slice(*found.span(1))]) if found else (0, "")


def _used_in_function(name: str, code: str, functions: list) -> bool:
    """True if a cipher in a function uses this top-level variable, not one of its own."""
    name = re.escape(name)
    use = re.compile(
        rf"createCipheriv\s*\([^;]{{0,200}}?,\s*{name}\s*[,)]|(?<![\w$])(?:iv|nonce)\s*:\s*{name}\s*[,}}]"
        rf"|(?<=[{{,])\s*{name}\s*(?=[,}}])"
    )
    own = re.compile(
        rf"\b(?:const|let|var)\s+(?:\{{[^}}]*|\[[^\]]*)?\b{name}\b"
        rf"|\([^()]*\b{name}\b[^()]*\)\s*(?::[^={{]*)?(?:=>|\{{)|(?<![\w$]){name}\s*=>"
    )
    for start, end in functions:
        header = max(code.rfind(";", 0, start), code.rfind("}", 0, start)) + 1
        for match in use.finditer(code, start, end):
            if not own.search(code, header, match.start()):
                return True
    return False


def _find_blocks(code: str) -> list:
    """[start, end, index of the block around it] for every {...}, in order of start."""
    blocks, parent = [], -1
    for match in re.finditer(r"[{}]", code):
        if match.group() == "{":
            blocks.append([match.start(), len(code), parent])
            parent = len(blocks) - 1
        elif parent >= 0:
            blocks[parent][1] = match.end()
            parent = blocks[parent][2]
    return blocks


def _block_around(blocks: list, starts: list, offset: int) -> tuple:
    """(start, end) of the smallest block around this offset, or of the file."""
    index = bisect.bisect_left(starts, offset) - 1
    while index >= 0 and blocks[index][1] <= offset:
        index = blocks[index][2]
    return tuple(blocks[index][:2]) if index >= 0 else (0, sys.maxsize)


def _functions(code: str, blocks: list) -> list:
    """(start, end) of every function body that is not inside another."""
    found = [match.span() for match in ARROW_VALUE.finditer(code)]
    for start, end, _ in blocks:
        header = code[max(0, start - 200) : start]
        if FUNCTION_HEADER.search(header) and not CONTROL_HEADER.search(header):
            found.append((start, end))
    outer = []
    for start, end in sorted(found):
        if not outer or start >= outer[-1][1]:
            outer.append((start, end))
    return outer


@rule("KS004")
def ks004_repeated_iv(name: str, language: str, text: str) -> Iterator[Finding]:
    """A fixed, key-derived or reused IV or nonce (JS/TS)."""
    if language not in ("javascript", "typescript") or not USES_CIPHERS.search(text):
        return
    code = plain_js(text)
    if not USES_CIPHERS.search(code):  # only named in a comment
        return
    lines, starts = line_index(text)
    problems = {}  # line -> message
    stored = [match for match in STORED.finditer(code) if _is_iv(match.group(1))]
    fixed_at = {match.start() for match in stored if match.group("fixed")}
    blocks = _find_blocks(code)
    functions = _functions(code, blocks) if any(match.group("random") for match in stored) else []
    block_starts, changes, searched = [block[0] for block in blocks], {}, 0
    for match in stored:
        variable, line = match.group(1), line_of(starts, match.start())
        if match.group("fixed"):
            block = 0, sys.maxsize
            if DECLARED.search(code[max(0, match.start() - 10) : match.start()]):
                block = _block_around(blocks, block_starts, match.start())
            place = variable, block
            if match.group("sign") == ":":  # { iv: Buffer.alloc(16) } cannot change
                problems[line] = FIXED_IV
                continue
            if place not in changes:
                searched += min(block[1], len(code)) - block[0]
                changes[place] = searched > MAX_SEARCHED or _changes_later(variable, code, block, fixed_at)
            if not changes[place]:
                problems[line] = FIXED_IV
        elif match.group("key"):
            if _is_key(match.group(5)):
                problems[line] = KEY_IV
        elif not any(start < match.start() < end for start, end in functions):
            searched += len(code)
            if searched <= MAX_SEARCHED and _used_in_function(variable, code, functions):
                problems[line] = REUSED_IV
    for match in CIPHER_CALL.finditer(code):
        offset, argument = _third_argument(call_arguments(code[match.end() - 1 : match.end() + MAX_CALL], 0))
        found = ARGUMENT.match(argument)
        line = line_of(starts, match.end() + offset + len(argument) - len(argument.lstrip()))
        if found and found.group("fixed"):
            problems[line] = FIXED_IV
        elif found and _is_key(found.group(3) or found.group("key")):
            problems[line] = KEY_IV
    for line, message in sorted(problems.items()):
        yield Finding("KS004", "high", name, line, message, snippet_at(lines, line))
