"""KS010 for JavaScript and TypeScript: short RSA keys, old encryption padding, SHA-1 or MD5 signatures."""

import bisect
import re
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from js_mask import plain_js
from js_scopes import hidden_parts, is_hidden
from js_values import Reader
from rsa_problems import NO_PADDING, OLD_PADDING, OLD_SIGNATURE, key_problem
from skipped_paths import TEST_FILE

# In plain_js() output the "-" in a string is a space, hence \W.
# Node and Web Crypto; JSEncrypt
SIZE = re.compile(r"(?<![\w$])(?:modulusLength|default_key_size)['\"]?\s*(?:\]\s*)?[:=](?!=)\s*")
# node-forge and node-rsa: generateKeyPair(1024), generateKeyPair({ bits: 1024 }), new NodeRSA({ b: 1024 })
MAKE = re.compile(r"(?:\.\s*(?:generateKeyPair|createKeyPairGenerationState)|\bnew\s+NodeRSA)\s*\(")
NODE_CIPHER = re.compile(r"(?<![\w$])(?:publicEncrypt|privateDecrypt)\s*\(")
CIPHER = re.compile(r"(?<![\w$])([\w$]+)\s*(?:[?!]\s*)?\.\s*(?:encrypt|decrypt)\s*\(")
JSENCRYPT = re.compile(r"(?<![\w$])([\w$]+)\s*(?::[^=;,(){}]{0,60})?=\s*new\s+JSEncrypt\b")
NODE_RSA_OLD = re.compile(r"\bencryptionScheme['\"]?\s*[:=]\s*(?:\{\s*scheme\s*:\s*)?['\"]pkcs1['\"]")
OLD_HASH = re.compile(r"['\"](?:RSA\W)?(?:SHA\W?1|MD5)(?:WithRSAEncryption)?['\"]", re.I)
SIGN = re.compile(r"(?<![\w$])(?:create(Sign|Verify)|crypto\s*\.\s*(sign|verify))\s*\(")
# Web Crypto: { name: "RSA-PSS", hash: "SHA-1" }, in either order, with hash: { name: "SHA-1" } too
WEB_NAME = r"\bname['\"]?\s*:\s*['\"](?:RSASSA\WPKCS1\Wv1_5|RSA\WPSS|ECDSA)['\"]"
WEB_HASH = r"\bhash['\"]?\s*:\s*(?:\{\s*['\"]?name['\"]?\s*:\s*['\"]SHA\W1['\"]\s*(?:,\s*)?\}|['\"]SHA\W1['\"])"
WEB_SIGN = re.compile(rf"{WEB_NAME}[^{{}}]{{0,200}}?{WEB_HASH}|{WEB_HASH}[^{{}}]{{0,200}}?{WEB_NAME}", re.I)
# the rest of importKey(..., algorithm, extractable, ["verify"])
USAGES = re.compile(r"[^{};]{0,200}\}\s*,\s*[\w$!]+\s*,\s*\[([^\[\]]{0,100})\]")
# import { sign as s } from "node:crypto", const { verify } = require("crypto")
NAMED = re.compile(r"\{([^{}]{0,300})\}\s*(?:from\s*|=\s*require\s*\(\s*)['\"](?:node\W)?crypto['\"]")
OLD_ENCRYPTION = [("medium", OLD_PADDING)]
RANK = ("high", "medium", "low")


def _size(read: Reader, text: str) -> int:
    """1024, "1024" or a name for one; None if it is not known."""
    return read.number(read.follow(text).strip("'\""))


def _make_problem(read: Reader, start: int) -> list:
    first = (read.pieces(start) or [""])[0]
    options = read.options(first)
    return key_problem(_size(read, first if options is None else options.get("bits") or options.get("b") or ""))


def _node_problem(read: Reader, start: int) -> list:
    """publicEncrypt({ key, padding }, data). Without a padding, Node uses OAEP."""
    options = read.options((read.pieces(start) or [""])[0]) or {}
    padding = options.get("padding", "")
    padding = (read.follow(padding) or padding).rpartition(".")[2].strip()
    return {"RSA_NO_PADDING": [("high", NO_PADDING)], "RSA_PKCS1_PADDING": OLD_ENCRYPTION}.get(padding, [])


def _cipher_problem(read: Reader, match: re.Match, old: set, forge: bool) -> list:
    """key.encrypt(data, scheme) in node-forge, and JSEncrypt's encrypt(data)."""
    arguments = read.pieces(match.end())
    if len(arguments) > 1 and not arguments[-1]:
        arguments.pop()  # encrypt(data,)
    if len(arguments) > 1:
        scheme = read.follow(arguments[1]).strip("'\"").upper()
        return OLD_ENCRYPTION if re.fullmatch(r"RSAES\WPKCS1\WV1_5", scheme) else []
    # both use PKCS#1 v1.5 when no scheme is given
    is_old = match.group(1) in old or forge and re.search(r"(?:pub|priv)\w*key$", match.group(1), re.I)
    return OLD_ENCRYPTION if arguments and arguments[0] and is_old else []


@rule("KS010")
def ks010_weak_rsa(name: str, language: str, text: str) -> Iterator[Finding]:
    """RSA keys under 2048 bits, PKCS#1 v1.5 encryption, SHA-1 or MD5 signatures (JS/TS)."""
    if language not in ("javascript", "typescript") or TEST_FILE.search(name):
        return
    if not re.search(r"rsa|modulusLength|crypt|sign|verify|forge", text, re.I):
        return
    code = plain_js(text)
    read, forge = Reader(code), "forge" in code
    old = {match.group(1) for match in JSENCRYPT.finditer(code)}
    found = []  # (offset, [(severity, message)])
    for match in SIZE.finditer(code):
        value = (read.pieces(match.end(), one_value=True) or [""])[0]
        found.append((match.start(), key_problem(_size(read, value))))
    found += [(match.start(), _make_problem(read, match.end())) for match in MAKE.finditer(code)]
    found += [(match.start(), _node_problem(read, match.end())) for match in NODE_CIPHER.finditer(code)]
    found += [(match.start(), OLD_ENCRYPTION) for match in NODE_RSA_OLD.finditer(code)]
    if old or forge:
        found += [(match.start(), _cipher_problem(read, match, old, forge)) for match in CIPHER.finditer(code)]
    signers = [(match, (match.group(1) or match.group(2)).lower()) for match in SIGN.finditer(code)]
    imported = {}  # local name -> sign or verify; "sign" if it is used for both, because that is more severe
    given = re.findall(r"(?:^|,)\s*(sign|verify)\b(?:\s*(?:as\b|:)\s*([\w$]+))?", ",".join(NAMED.findall(code)[:5]))
    for action, other in given[:9]:
        imported[other or action] = min(action, imported.get(other or action, action))
    hidden = hidden_parts(code, set(imported)) if imported else {}
    for local, action in imported.items():
        for match in re.finditer(rf"(?<![\w$.]){re.escape(local)}\s*\(", code):
            if not is_hidden(hidden, local, match.start()):  # not function f(sign) { sign("md5") }
                signers.append((match, action))
    for match, action in signers:
        if OLD_HASH.fullmatch(read.follow((read.pieces(match.end()) or [""])[0])):
            found.append((match.start(), [("low" if action == "verify" else "medium", OLD_SIGNATURE)]))
    for match in WEB_SIGN.finditer(code):
        usages = USAGES.match(code, match.end())
        checks = "verify" in usages.group(1) and "sign" not in usages.group(1) if usages else (
            re.search(r"\bverify\s*\(\s*\{\s*\Z", code[max(0, match.start() - 60) : match.start()])
        )
        found.append((match.start(), [("low" if checks else "medium", OLD_SIGNATURE)]))
    lines, starts = line_index(text)
    by_line = {}
    for offset, problems in found:
        for severity, message in problems:
            by_line.setdefault(bisect.bisect_right(starts, offset), []).append((RANK.index(severity), message))
    for line, problems in sorted(by_line.items()):
        rank, message = min(problems)
        yield Finding("KS010", RANK[rank], name, line, message, snippet_at(lines, line))
