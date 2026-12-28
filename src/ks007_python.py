"""KS007 for Python: password hashing and key derivation that is too fast, or has a fixed salt."""

import ast
import re
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from kdf_costs import (
    FIXED_SALT, SHORT_SALT, argon2_problem, bcrypt_problem, pbkdf2_problem, scrypt_problem, worst,
)
from python_imports import full_name, imported_names
from python_tree import parse_python
from skipped_paths import TEST_FILE

# function | algorithm | settings, each "name position keyword value-when-left-out" ("-" where there is none)
FUNCTIONS = [
    (re.compile(path), algorithm, [setting.split() for setting in settings.split(", ")])
    for path, algorithm, settings in (
        (r"hashlib\.pbkdf2_hmac", "pbkdf2", "hash 0 hash_name -, salt 2 salt -, cost 3 iterations -"),
        (r"cryptography\..*\.PBKDF2HMAC", "pbkdf2", "hash 0 algorithm -, salt 2 salt -, cost 3 iterations -"),
        (r"Crypto(?:dome)?\.Protocol\.KDF\.PBKDF2", "pbkdf2",
         "hash 5 hmac_hash_module sha1, salt 1 salt -, cost 3 count 1000"),
        (r"passlib\.hash\.(?:django_)?pbkdf2_\w+\.(?:using|hash|encrypt)", "pbkdf2", "salt - salt -, cost - rounds -"),
        (r"hashlib\.scrypt", "scrypt", "salt - salt -, n - n -, r - r -, p - p -"),
        (r"cryptography\..*\.Scrypt", "scrypt", "salt 0 salt -, n 2 n -, r 3 r -, p 4 p -"),
        (r"Crypto(?:dome)?\.Protocol\.KDF\.scrypt", "scrypt", "salt 1 salt -, n 3 N -, r 4 r -, p 5 p -"),
        (r"bcrypt\.gensalt", "bcrypt", "cost 0 rounds -"),
        (r"Crypto(?:dome)?\.Protocol\.KDF\.bcrypt", "bcrypt", "salt 2 salt -, cost 1 cost -"),
        (r"passlib\.hash\.(?:django_)?bcrypt\w*\.(?:using|hash|encrypt)", "bcrypt", "cost - rounds -"),
        (r"argon2\.PasswordHasher", "argon2", "passes 0 time_cost 3, memory 1 memory_cost 65536"),
        (r"argon2\.low_level\.hash_secret(?:_raw)?", "argon2",
         "salt 1 salt -, passes 2 time_cost -, memory 3 memory_cost -"),
        (r"cryptography\..*\.Argon2(?:id|i|d)", "argon2", "salt - salt -, passes - iterations -, memory - memory_cost -"),
    )
]
WERKZEUG = re.compile(r"werkzeug\.security\.generate_password_hash")
RANDOM = re.compile(r"os\.urandom|secrets\.token_bytes|Crypto(?:dome)?\.Random\.get_random_bytes")


def _constants(tree: ast.Module) -> dict:
    """Name -> its only value in the file. A parameter counts with its default."""
    values = {}

    def give(name, value):
        values[name] = None if name in values else value

    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            for target in getattr(node, "targets", None) or [node.target]:
                give(getattr(target, "id", None) or getattr(target, "attr", None), node.value)
        elif isinstance(node, (ast.AugAssign, ast.For, ast.NamedExpr)):
            give(getattr(node.target, "id", None) or getattr(node.target, "attr", None), None)
        elif isinstance(node, ast.arguments):
            names = [arg.arg for arg in [*node.posonlyargs, *node.args]]
            defaults = [None] * (len(names) - len(node.defaults)) + node.defaults
            for name, default in zip(names + [arg.arg for arg in node.kwonlyargs], defaults + node.kw_defaults):
                give(name, default)
    return values


def _follow(node: ast.AST, constants: dict) -> ast.AST:
    """The value behind a name or attribute; None if it is not known."""
    for _ in range(5):
        if not isinstance(node, (ast.Name, ast.Attribute)):
            return node
        node = constants.get(getattr(node, "id", None) or getattr(node, "attr", None))
    return None


def _number(node: ast.AST, constants: dict, depth: int = 0) -> int:
    """600_000, 2**14, 1 << 14, 100 * 1000 or a name for one; None if it is not known."""
    if isinstance(node, int):  # a library's own default
        return node
    node = _follow(node, constants)
    if isinstance(node, ast.Constant):
        return node.value if type(node.value) is int else None
    if isinstance(node, ast.BinOp) and depth < 5:
        left, right = _number(node.left, constants, depth + 1), _number(node.right, constants, depth + 1)
        if left is None or right is None or not (0 <= left < 2**40 and 0 <= right < 2**40):
            return None
        if isinstance(node.op, ast.Mult):
            return left * right
        if isinstance(node.op, ast.Pow) and left <= 1024 and right <= 40:
            return left**right
        if isinstance(node.op, ast.LShift) and right <= 40:
            return left << right
    return None


def _hash_name(node: ast.AST, constants: dict) -> str:
    """sha256 for "sha256", hashes.SHA256() and Crypto.Hash.SHA256."""
    if isinstance(node, str):
        return node
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, (ast.Name, ast.Attribute)):
        name = getattr(node, "id", None) or node.attr
        if name.lower().startswith(("sha", "md5")):
            return name
        node = _follow(node, constants)
        return _hash_name(node, {}) if isinstance(node, (ast.Constant, ast.Call)) else ""
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def _salt_problem(node: ast.AST, constants: dict, names: dict) -> list:
    node = _follow(node, constants)
    if isinstance(node, ast.Call):
        if RANDOM.fullmatch(full_name(node.func, names)):
            size = _number(node.args[0], constants) if node.args else None
            return [("low", SHORT_SALT.format(size))] if size is not None and size < 16 else []
        called = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
        if called == "encode":
            node = _follow(node.func.value, constants)
        elif called in ("fromhex", "unhexlify", "b64decode", "bytes") and node.args:
            node = _follow(node.args[0], constants)
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return [("medium", FIXED_SALT)]
    return []


def _werkzeug_problem(method: str) -> list:
    """pbkdf2:sha256:1000 or scrypt:16384:8:1"""
    parts = method.split(":")
    if parts[0] == "pbkdf2" and len(parts) == 3 and parts[2].isdigit():
        return pbkdf2_problem(int(parts[2]), parts[1])
    if parts[0] == "scrypt" and len(parts) == 4 and all(part.isdigit() for part in parts[1:]):
        return scrypt_problem(*map(int, parts[1:]))
    return []


def _problems(call: ast.Call, names: dict, constants: dict) -> list:
    """[(severity, message)] for one call."""

    def setting(position, keyword, missing="-"):
        if position != "-" and int(position) < len(call.args):
            return call.args[int(position)]
        default = None if missing == "-" else int(missing) if missing.isdigit() else missing
        return next((k.value for k in call.keywords if k.arg == keyword), default)

    called = full_name(call.func, names)
    if WERKZEUG.fullmatch(called):
        method = _follow(setting(1, "method"), constants)
        return _werkzeug_problem(method.value) if isinstance(getattr(method, "value", None), str) else []
    for function, algorithm, settings in FUNCTIONS:
        if not function.fullmatch(called):
            continue
        if any(k.arg is None for k in call.keywords) or any(isinstance(arg, ast.Starred) for arg in call.args):
            return []  # f(**options): the settings cannot be seen
        given = {name: setting(*where) for name, *where in settings}
        found = _salt_problem(given.pop("salt", None), constants, names)
        hash_name = _hash_name(given.pop("hash", None), constants)
        if algorithm == "pbkdf2" and "passlib" in called:
            hash_name = called.split(".")[2].rpartition("_")[2]
        if algorithm == "pbkdf2" and setting(4, "prf") is not None and "Protocol" in called:
            hash_name = ""  # a function of their own
        numbers = {name: _number(node, constants) for name, node in given.items()}
        if None not in numbers.values():
            if algorithm == "pbkdf2":
                found += pbkdf2_problem(numbers["cost"], hash_name)
            elif algorithm == "scrypt":
                found += scrypt_problem(numbers["n"], numbers["r"], numbers["p"])
            elif algorithm == "bcrypt":
                found += bcrypt_problem(numbers["cost"])
            else:
                found += argon2_problem(numbers["memory"], numbers["passes"])
        return found
    return []


@rule("KS007")
def ks007_weak_kdf(name: str, language: str, text: str) -> Iterator[Finding]:
    """PBKDF2, scrypt, bcrypt or Argon2 with a low cost or a fixed salt (Python)."""
    if language != "python" or TEST_FILE.search(name):
        return
    if not re.search(r"pbkdf2|scrypt|bcrypt|argon2|generate_password_hash", text, re.I):
        return
    tree = parse_python(text)
    names, constants = imported_names(tree), _constants(tree)
    lines, _ = line_index(text)
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
    for call in sorted(calls, key=lambda node: (node.lineno, node.col_offset)):
        problems = _problems(call, names, constants)
        if problems:
            severity, message = worst(problems)
            yield Finding("KS007", severity, name, call.lineno, message, snippet_at(lines, call.lineno))
