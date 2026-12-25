"""KS003 for Python: ECB mode, and ciphers that are broken or outdated."""

import ast
import re
from typing import Iterator

from core import Finding, line_index, parse_python, rule, snippet_at

ECB_MESSAGE = "ECB mode leaks patterns, because equal blocks encrypt to equal blocks; use AES-GCM or ChaCha20-Poly1305"
BROKEN_MESSAGE = "{cipher} is broken; use AES-GCM or ChaCha20-Poly1305"
OUTDATED_MESSAGE = "{cipher} is outdated (64-bit blocks leak data in volume); use AES-GCM or ChaCha20-Poly1305"

# Name in pycryptodome, cryptography or pyDes -> name in the report.
BROKEN = {"DES": "DES", "des": "DES", "ARC4": "RC4", "ARC2": "RC2", "RC2": "RC2", "XOR": "XOR"}
OUTDATED = {"DES3": "3DES", "TripleDES": "3DES", "triple_des": "3DES", "Blowfish": "Blowfish",
            "CAST": "CAST5", "CAST5": "CAST5", "IDEA": "IDEA"}

CIPHER_CALL = re.compile(
    r"Crypto(?:dome)?\.Cipher\.(\w+)\.new|cryptography\..*\.algorithms\.(\w+)|pyDes\.(\w+)"
)
ECB_CALL = re.compile(r"cryptography\..*\.modes\.ECB")
ECB_CONSTANT = re.compile(r"Crypto(?:dome)?\.Cipher\.\w+\.MODE_ECB|pyDes\.ECB")


def _imported_names(tree: ast.Module) -> dict:
    """Local name -> full dotted path, for every import in the file."""
    names = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                names[alias.asname or top] = alias.name if alias.asname else top
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                names[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return names


def _full_name(node: ast.AST, names: dict) -> str:
    """'Crypto.Cipher.AES.new' for AES.new after from Crypto.Cipher import AES; '' if not imported."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name) or node.id not in names:
        return ""
    return ".".join([names[node.id], *reversed(parts)])


def _cipher_problem(call: ast.Call, names: dict) -> tuple:
    """(severity, message) if this call sets up a weak cipher, else ('', '')."""
    called = _full_name(call.func, names)
    if ECB_CALL.fullmatch(called):
        return "high", ECB_MESSAGE
    match = CIPHER_CALL.fullmatch(called)
    cipher = next(filter(None, match.groups())) if match else ""
    if cipher in BROKEN:
        return "high", BROKEN_MESSAGE.format(cipher=BROKEN[cipher])
    if cipher in OUTDATED:
        return "medium", OUTDATED_MESSAGE.format(cipher=OUTDATED[cipher])
    if cipher == "AES" and match.group(1) and len(call.args) < 2 and all(
        keyword.arg == "key" for keyword in call.keywords
    ):
        return "high", "AES.new() without a mode means ECB in PyCrypto; " + ECB_MESSAGE
    return "", ""


def _keep_worst(problems: dict, line: int, severity: str, message: str) -> None:
    """One finding per line: the most severe, and on a tie the weak cipher rather than how it is used."""
    def rank(found: tuple) -> tuple:
        return found[0] == "high", ECB_MESSAGE not in found[1]

    if line not in problems or rank((severity, message)) > rank(problems[line]):
        problems[line] = severity, message


@rule("KS003")
def ks003_weak_ciphers(name: str, language: str, text: str) -> Iterator[Finding]:
    """ECB mode, DES, 3DES, RC4, RC2, Blowfish, CAST5 or IDEA (Python)."""
    if language != "python" or not re.search(r"Crypto|cryptography|pyDes", text):
        return
    tree = parse_python(text)
    names = _imported_names(tree)
    lines, _ = line_index(text)
    problems = {}  # line -> (severity, message)
    stack = [tree]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Compare):
            # if mode == AES.MODE_ECB: raise ... names the constant without using it
            for operand in [node.left, *node.comparators]:
                parts = operand.elts if isinstance(operand, (ast.Tuple, ast.List, ast.Set)) else [operand]
                stack.extend(part for part in parts if not ECB_CONSTANT.fullmatch(_full_name(part, names)))
            continue
        if isinstance(node, ast.Call):
            severity, message = _cipher_problem(node, names)
            if message:
                _keep_worst(problems, node.lineno, severity, message)
        if isinstance(node, (ast.Attribute, ast.Name)) and ECB_CONSTANT.fullmatch(_full_name(node, names)):
            _keep_worst(problems, node.lineno, "high", ECB_MESSAGE)
        stack.extend(ast.iter_child_nodes(node))
    for line, (severity, message) in sorted(problems.items()):
        yield Finding("KS003", severity, name, line, message, snippet_at(lines, line))
