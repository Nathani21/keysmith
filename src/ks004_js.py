"""KS004 for JavaScript and TypeScript: an IV or nonce that is fixed, taken from the key, or reused."""

import re
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from js_helpers import call_arguments, line_of
from js_mask import plain_js
from names import name_parts

FIXED_IV = "this IV or nonce is always the same; make a new random one for every message"
KEY_IV = "this IV or nonce is taken from the key, so it repeats; make a new random one for every message"
REUSED_IV = "this IV or nonce is made once and used for every message; make it inside the function that encrypts"

USES_CIPHERS = re.compile(r"create(?:C|Dec)ipheriv|\bsubtle\b|CryptoJS|crypto-js|\bforge\b|\bsecretbox\b")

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
    r"(?<![\w$])([\w$]+)['\"]?\s*(?::\s*[\w$.<>|\[\] ]{1,60}=|[:=])\s*"
    rf"(?:(?P<fixed>{FIXED_VALUE})|(?P<key>{KEY_VALUE})|(?P<random>{RANDOM_VALUE}))" + END,
    re.I,
)
ARGUMENT = re.compile(rf"\s*(?:(?P<fixed>{FIXED_VALUE})|(?P<key>{KEY_VALUE}|[\w$.]+))\s*\Z", re.I)
# Limits that keep hostile files fast: characters of one call, and IV variables looked at per file.
MAX_CALL, MAX_IVS = 500, 200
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


def _changes_later(name: str, code: str, fixed_at: set) -> bool:
    """True if the variable is filled or given another value: getRandomValues(iv), iv.set(...), iv = other."""
    name = re.escape(name)
    filled = (
        rf"(?:getRandomValues|randomFill(?:Sync)?|\.copy)\(\s*(?:[\w$]+\.)?{name}\b"
        rf"|(?<![\w$]){name}(?:\.(?:set|write\w*)\(|\[[^\]\n]*\]\s*[-+^|&]?=(?!=))"
    )
    if re.search(filled, code):
        return True
    assigned = re.finditer(rf"(?<![\w$])(?<!const )(?<!let )(?<!var ){name}\s*=(?![=>])", code)
    return any(match.start() not in fixed_at for match in assigned)


def _third_argument(arguments: str) -> tuple:
    """(offset, text) of the third argument, commas inside brackets ignored; (0, '') if there is none."""
    flat, count = arguments, 1
    while count:
        flat, count = GROUP.subn(lambda match: "_" * len(match.group()), flat)
    commas = [i for i, char in enumerate(flat) if char == ","][:3]
    if len(commas) < 2:
        return 0, ""
    end = commas[2] if len(commas) > 2 else len(arguments)
    return commas[1] + 1, arguments[commas[1] + 1 : end]


def _used_in_function(name: str, code: str, blocks: list) -> bool:
    """True if a cipher inside a function uses this top-level variable, not its own of the same name."""
    name = re.escape(name)
    use = re.compile(
        rf"createCipheriv\s*\([^;]{{0,200}}?,\s*{name}\s*[,)]|(?<![\w$])(?:iv|nonce)\s*:\s*{name}\s*[,}}]"
        rf"|(?<=[{{,])\s*{name}\s*(?=[,}}])"
    )
    own = re.compile(rf"\b(?:const|let|var)\s+(?:\{{[^}}]*|\[[^\]]*)?\b{name}\b|\([^()]*\b{name}\b[^()]*\)\s*(?::[^={{]*)?(?:=>\s*)?\{{")
    for start, end in blocks:
        header = max(code.rfind(";", 0, start), code.rfind("}", 0, start)) + 1
        for match in use.finditer(code, start, end):
            if not own.search(code, header, match.start()):
                return True
    return False


def _top_blocks(code: str) -> list:
    """(start, end) of every {...} that is not inside another."""
    blocks, depth, start = [], 0, 0
    for match in re.finditer(r"[{}]", code):
        if match.group() == "{":
            start = start if depth else match.start()
            depth += 1
        elif depth:
            depth -= 1
            if not depth:
                blocks.append((start, match.end()))
    return blocks


@rule("KS004")
def ks004_repeated_iv(name: str, language: str, text: str) -> Iterator[Finding]:
    """A fixed, key-derived or reused IV or nonce (JS/TS)."""
    if language not in ("javascript", "typescript") or not USES_CIPHERS.search(text):
        return
    code = plain_js(text)
    if not USES_CIPHERS.search(code) and "crypto-js" not in text:
        return
    lines, starts = line_index(text)
    problems = {}  # line -> message
    stored = [match for match in STORED.finditer(code) if _is_iv(match.group(1))]
    fixed_at = {match.start() for match in stored if match.group("fixed")}
    blocks, changes, reused_checks = _top_blocks(code), {}, 0
    for match in stored:
        variable, line = match.group(1), line_of(starts, match.start())
        if match.group("fixed"):
            inline = code[match.end(1) :].lstrip("'\" ")[:1] == ":" and "=" not in match.group().split(match.group("fixed"))[0]
            if variable not in changes and len(changes) == MAX_IVS:
                continue
            if variable not in changes:
                changes[variable] = _changes_later(variable, code, fixed_at)
            if inline or not changes[variable]:
                problems[line] = FIXED_IV
        elif match.group("key"):
            if _is_key(match.group(4)):
                problems[line] = KEY_IV
        elif reused_checks < MAX_IVS and not any(start < match.start() < end for start, end in blocks):
            reused_checks += 1
            if _used_in_function(variable, code, blocks):
                problems[line] = REUSED_IV
    for match in CIPHER_CALL.finditer(code):
        offset, argument = _third_argument(call_arguments(code[match.end() - 1 : match.end() + MAX_CALL], 0))
        found = ARGUMENT.match(argument)
        if not found:
            continue
        line = line_of(starts, match.end() + offset + len(argument) - len(argument.lstrip()))
        if found.group("fixed"):
            problems[line] = FIXED_IV
        elif _is_key(found.group(3) or found.group("key")):
            problems[line] = KEY_IV
    for line, message in sorted(problems.items()):
        yield Finding("KS004", "high", name, line, message, snippet_at(lines, line))
