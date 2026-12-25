"""KS003 for JavaScript and TypeScript: ECB mode, and ciphers that are broken or outdated."""

import re
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from js_helpers import line_of
from js_mask import plain_js

ECB_MESSAGE = "ECB mode leaks patterns, because equal blocks encrypt to equal blocks; use aes-256-gcm"
BROKEN_MESSAGE = "{cipher} is broken; use aes-256-gcm"
OUTDATED_MESSAGE = "{cipher} is outdated (64-bit blocks leak data in volume); use aes-256-gcm"
CREATE_CIPHER_MESSAGE = (
    "{call}() makes the key and IV from the password with one unsalted MD5 pass, so the IV repeats; "
    "use crypto.createCipheriv with a scrypt key and a random IV"
)

# Start of an OpenSSL, node-forge or crypto-js cipher name -> (name in the report, broken?).
WEAK_CIPHERS = {
    "3des": ("3DES", False), "des-ede": ("3DES", False), "des3": ("3DES", False), "tripledes": ("3DES", False),
    "des": ("DES", True), "rc4": ("RC4", True), "rc2": ("RC2", True), "bf": ("Blowfish", False),
    "blowfish": ("Blowfish", False), "cast": ("CAST5", False), "idea": ("IDEA", False),
}

# Matched against plain_js() output, where the punctuation in a string is a space.
MODE = r"(?: (?:ecb|cbc|cfb\d?|ofb))"
CIPHER_NAME = re.compile(
    rf"(['\"])((?:aes|aria|camellia|sm4)(?: \d+)? ecb|(?:3des|des(?: ede3?)?|des3){MODE}?|des ede3? cfb[18]"
    rf"|rc4(?: 40)?|rc2(?: \d+)?{MODE}|(?:bf|blowfish|cast5?|idea){MODE})\1",
    re.I,
)
USES_CIPHER_NAMES = re.compile(r"\bcreate(?:De)?[cC]ipher(?:iv)?\b")
# crypto.createCipher(name, password); node-forge's cipher.createCipher takes a real key.
CREATE_CIPHER = re.compile(r"(?<![\w$])(?<!cipher\.)(create(?:Cipher|Decipher))\s*\(")
CRYPTO_JS = re.compile(r"(?<![\w$])(?:(DES|TripleDES|RC4|RC4Drop|Blowfish)\s*\.\s*(?:encrypt|decrypt)\s*\(|mode\.ECB\b)")
COMPARED_BEFORE = re.compile(r"(?:[=!]=|\bcase)\s*\Z")
COMPARED_AFTER = re.compile(r"\s*[=!]=")


def _weak_cipher(cipher: str) -> tuple:
    """(severity, message) for a weak cipher name such as des-ede3-cbc, RC4Drop or aes-128-ecb."""
    for start, (label, broken) in WEAK_CIPHERS.items():
        if cipher.lower().startswith(start):
            return ("high", BROKEN_MESSAGE.format(cipher=label)) if broken else (
                "medium", OUTDATED_MESSAGE.format(cipher=label))
    return "high", ECB_MESSAGE


@rule("KS003")
def ks003_weak_ciphers(name: str, language: str, text: str) -> Iterator[Finding]:
    """ECB mode, DES, 3DES, RC4, RC2, Blowfish, CAST5, IDEA or createCipher() (JS/TS)."""
    if language not in ("javascript", "typescript"):
        return
    if not USES_CIPHER_NAMES.search(text) and not CRYPTO_JS.search(text):
        return
    code = plain_js(text)
    lines, starts = line_index(text)
    problems = {}  # line -> (severity, message); a weak cipher outranks its mode and createCipher()
    if USES_CIPHER_NAMES.search(code):
        for match in CIPHER_NAME.finditer(code):
            cipher = text[match.start(2) : match.end(2)]
            before, after = code[max(0, match.start() - 20) : match.start()], code[match.end() : match.end() + 20]
            is_key = re.search(r"[{,]\s*\Z", before) and re.match(r"\s*:", after)
            if " " in cipher or COMPARED_BEFORE.search(before) or COMPARED_AFTER.match(after) or is_key:
                continue
            problems.setdefault(line_of(starts, match.start()), _weak_cipher(cipher))
    for match in CRYPTO_JS.finditer(code):
        if match.group(1):
            problems[line_of(starts, match.start())] = _weak_cipher(match.group(1))
        else:
            problems.setdefault(line_of(starts, match.start()), ("high", ECB_MESSAGE))
    for match in CREATE_CIPHER.finditer(code):
        message = CREATE_CIPHER_MESSAGE.format(call=match.group(1))
        problems.setdefault(line_of(starts, match.start()), ("high", message))
    for line, (severity, message) in sorted(problems.items()):
        yield Finding("KS003", severity, name, line, message, snippet_at(lines, line))
