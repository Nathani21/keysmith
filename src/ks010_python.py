"""KS010 for Python: short RSA keys, old encryption padding, and SHA-1 or MD5 signatures."""

import ast
import re
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from python_imports import full_name, imported_names
from python_tree import parse_python
from python_values import constants_in, follow
from rsa_problems import OLD_PADDING, OLD_SIGNATURE, key_problem
from skipped_paths import TEST_FILE

# Path of a call that makes a key -> where the size is: by position, and by name.
KEY_CALLS = (
    (re.compile(r"cryptography\..*\.(?:rsa\.generate_private_key|dh\.generate_parameters)"), 1, "key_size"),
    (re.compile(r"cryptography\..*\.dsa\.generate_(?:private_key|parameters)"), 0, "key_size"),
    (re.compile(r"Crypto(?:dome)?\.PublicKey\.(?:RSA|DSA)\.generate|paramiko\.(?:\w+\.)?(?:RSAKey|DSSKey)\.generate"), 0, "bits"),
    (re.compile(r"rsa\.newkeys"), 0, "nbits"),
)
OLD_ENCRYPTION = re.compile(r"Crypto(?:dome)?\.Cipher\.PKCS1_v1_5\.new|rsa\.(?:encrypt|decrypt)")
OLD_PADDING_CALL = re.compile(r"cryptography\..*\.PKCS1v15")
OLD_HASH = re.compile(r"cryptography\..*\.hashes\.(?:SHA1|MD5)|Crypto(?:dome)?\.Hash\.(?:SHA1?|MD5)\.new")
RANK = ("high", "medium", "low")


def _number(node: ast.AST, constants: dict) -> int:
    """1024, 2 ** 10, 1 << 10, 128 * 8 or a name for one; None if it is not known."""
    node = follow(node, constants)
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    if isinstance(node, ast.BinOp):
        left, right = follow(node.left, constants), follow(node.right, constants)
        left, right = getattr(left, "value", None), getattr(right, "value", None)
        if type(left) is int and type(right) is int and 0 <= left <= 65536 and 0 <= right <= 65536:
            if isinstance(node.op, ast.Mult):
                return left * right
            if isinstance(node.op, (ast.Pow, ast.LShift)) and right <= 16:
                return left**right if isinstance(node.op, ast.Pow) else left << right
    return None


def _argument(call: ast.Call, position: int, name: str) -> ast.AST:
    """An argument given by name or by position; None if it is not there."""
    named = [keyword.value for keyword in call.keywords if keyword.arg == name]
    if not named and any(isinstance(arg, ast.Starred) for arg in call.args[: position + 1]):
        return None
    return (named or call.args[position : position + 1] or [None])[0]


def _given(call: ast.Call, names: dict, constants: dict, deep: int = 3) -> list:
    """Full names of the arguments, and of theirs: ec.ECDSA(utils.Prehashed(hashes.SHA1())) gives all three."""
    paths, most = [], None if deep == 3 else 3
    for arg in [*call.args[:most], *(keyword.value for keyword in call.keywords[:most])]:
        known = follow(arg, constants) or arg
        paths.append(full_name(known.func if isinstance(known, ast.Call) else known, names))
        # SHA-1 inside MGF1 only spreads the padding, so it is not a weakness
        if deep > 1 and isinstance(known, ast.Call) and not paths[-1].endswith(".MGF1"):
            paths += _given(known, names, constants, deep - 1)
    return paths


def _call_problem(call: ast.Call, names: dict, constants: dict) -> list:
    """[(severity, message)] for one call."""
    called = full_name(call.func, names)
    for path, position, keyword in KEY_CALLS:
        if path.fullmatch(called):
            return key_problem(_number(_argument(call, position, keyword), constants))
    if OLD_ENCRYPTION.fullmatch(called):
        return [("medium", OLD_PADDING)]
    if called == "rsa.sign":
        given = follow(_argument(call, 2, "hash_method"), constants)
        return [("medium", OLD_SIGNATURE)] if getattr(given, "value", "") in ("SHA-1", "MD5") else []
    action = getattr(call.func, "attr", "")
    if action == "generate_key":  # pyOpenSSL: key.generate_key(crypto.TYPE_RSA, 1024)
        if re.fullmatch(r"OpenSSL\.crypto\.TYPE_[RD]SA", full_name(_argument(call, 0, "type"), names)):
            return key_problem(_number(_argument(call, 1, "bits"), constants))
    if action in ("encrypt", "decrypt") and any(map(OLD_PADDING_CALL.fullmatch, _given(call, names, constants))):
        return [("medium", OLD_PADDING)]
    if action in ("sign", "verify") and any(map(OLD_HASH.fullmatch, _given(call, names, constants))):
        return [("medium" if action == "sign" else "low", OLD_SIGNATURE)]
    return []


@rule("KS010")
def ks010_weak_rsa(name: str, language: str, text: str) -> Iterator[Finding]:
    """RSA keys under 2048 bits, PKCS#1 v1.5 encryption, SHA-1 or MD5 signatures (Python)."""
    if language != "python" or TEST_FILE.search(name):
        return
    if not re.search(r"cryptography|Crypto|\brsa\b|paramiko|OpenSSL", text):
        return
    tree = parse_python(text)
    names, constants = imported_names(tree), constants_in(tree)
    lines, _ = line_index(text)
    by_line = {}
    for node in ast.walk(tree):
        for severity, message in _call_problem(node, names, constants) if isinstance(node, ast.Call) else ():
            by_line.setdefault(node.lineno, []).append((RANK.index(severity), message))
    for line, problems in sorted(by_line.items()):
        rank, message = min(problems)
        yield Finding("KS010", RANK[rank], name, line, message, snippet_at(lines, line))
