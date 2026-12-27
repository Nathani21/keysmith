"""KS004 for Python: an IV or nonce that is fixed, taken from the key, or made once and reused."""

import ast
import re
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from python_tree import parse_python
from python_imports import full_name, imported_names

FIXED_IV = "this IV or nonce is always the same; make a new random one for every message"
KEY_IV = "this IV or nonce is taken from the key, so it repeats; make a new random one for every message"
REUSED_IV = "this IV or nonce is made once and used for every message; make it inside the function that encrypts"

PYCRYPTO_NEW = re.compile(r"Crypto(?:dome)?\.Cipher\.\w+\.new")
# modes.CBC(iv), modes.GCM(nonce, tag)
IV_FIRST = re.compile(r"cryptography\..*\.modes\.(?:CBC|CTR|GCM|OFB|CFB|CFB8)")
AEAD_CLASS = re.compile(r"cryptography\..*\.aead\.(?:AESGCM|AESCCM|AESOCB3|AESGCMSIV|ChaCha20Poly1305)")
CHACHA = re.compile(r"cryptography\..*\.algorithms\.ChaCha20")
IV_KEYWORDS = frozenset({"iv", "IV", "nonce", "initial_value", "initialization_vector"})

# Calls that give the same bytes every time when their arguments are fixed.
FIXED_CALLS = frozenset({"bytes", "bytearray", "fromhex", "unhexlify", "b64decode", "encode", "ljust", "rjust",
                         "zfill", "to_bytes", "range", "join", "a2b_hex"})
RANDOM_CALLS = frozenset({"urandom", "get_random_bytes", "token_bytes", "randbytes"})
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


def _called(node: ast.AST) -> str:
    """'fromhex' for bytes.fromhex(...), 'bytes' for bytes(...), '' if this is not a call."""
    func = getattr(node, "func", None)
    return getattr(func, "attr", getattr(func, "id", ""))


def _bindings(scope: ast.AST) -> dict:
    """Name -> values it is given in one function or module; None for a value that is not known."""
    values = {}
    if isinstance(scope, FUNCTIONS):
        args = scope.args
        positional = args.posonlyargs + args.args
        defaults = [None] * (len(positional) - len(args.defaults)) + args.defaults
        for arg, default in [*zip(positional, defaults), *zip(args.kwonlyargs, args.kw_defaults)]:
            values[arg.arg] = [default]
        for arg in filter(None, (args.vararg, args.kwarg)):
            values[arg.arg] = [None]
    stack = list(scope.body) if isinstance(scope.body, list) else [scope.body]
    while stack:
        node = stack.pop()
        if isinstance(node, (*FUNCTIONS, ast.ClassDef)):
            continue
        if isinstance(node, ast.Assign) and all(isinstance(target, ast.Name) for target in node.targets):
            for target in node.targets:
                values.setdefault(target.id, []).append(node.value)
            continue
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            values.setdefault(node.target.id, []).append(node.value)
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            values.setdefault(node.id, []).append(None)
        stack.extend(ast.iter_child_nodes(node))
    return values


def _attributes(owner: ast.ClassDef) -> dict:
    """Attribute -> values for one class, from self.iv = ... and from iv = ... in its body."""
    values = _bindings(owner)
    for node in ast.walk(owner):
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            for target in getattr(node, "targets", None) or [node.target]:
                if isinstance(target, ast.Attribute):
                    known = None if isinstance(node, ast.AugAssign) else node.value
                    values.setdefault(target.attr, []).append(known)
    return values


MAX_STEPS = 100  # followed from one value to the next


def _values_of(node: ast.AST, scopes: list, attributes: dict) -> tuple:
    """(values a name or self.attribute can have, how many scopes out it was found)."""
    if isinstance(node, ast.Name):
        for depth, scope in enumerate(reversed(scopes)):
            if node.id in scope:
                return scope[node.id], depth
    elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in ("self", "cls"):
        return attributes.get(node.attr, []), 0
    return [], 0


def _is_fixed(node: ast.AST, scopes: list, attributes: dict, seen: dict, steps: int = 0) -> bool:
    """True if an expression has the same value on every run: literals and conversions of them.

    seen remembers each answer, so shared values are worked out once and loops end.
    A chain longer than MAX_STEPS counts as not fixed, so the rest of the file is still checked.
    """
    key = id(node), id(scopes[-1])
    if key not in seen:
        seen[key] = False
        seen[key] = steps < MAX_STEPS and _find_fixed(node, scopes, attributes, seen, steps + 1)
    return seen[key]


def _find_fixed(node: ast.AST, scopes: list, attributes: dict, seen: dict, steps: int) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.Constant):
        return node.value is not None
    if isinstance(node, ast.Attribute) and node.attr.lower() == "block_size":
        return True
    if isinstance(node, (ast.Name, ast.Attribute)):
        values, depth = _values_of(node, scopes, attributes)
        outer = scopes[: len(scopes) - depth]  # a value is worked out where it was assigned
        return bool(values) and all(_is_fixed(value, outer, attributes, seen, steps) for value in values)
    if isinstance(node, ast.Call):
        if _called(node) not in FIXED_CALLS:
            return False
        parts = [*node.args, *(keyword.value for keyword in node.keywords)]
        owner = getattr(node.func, "value", None)
        if _called(node) in {"encode", "ljust", "rjust", "zfill", "to_bytes", "join"}:
            parts.append(owner)
    elif isinstance(node, ast.BinOp):
        parts = [node.left, node.right]
    elif isinstance(node, (ast.List, ast.Tuple)):
        parts = node.elts
    elif isinstance(node, ast.Subscript):
        parts = [node.value]
    else:
        return False
    return all(_is_fixed(part, scopes, attributes, seen, steps) for part in parts)


def _from_key(node: ast.AST) -> bool:
    """key, key[:16] or self.key[:16]; not key_iv, which is usually derived with a salt."""
    while isinstance(node, ast.Subscript):
        node = node.value
    words = set(re.split(r"[\W_]+", getattr(node, "id", getattr(node, "attr", "")).lower()))
    return "key" in words and not words & {"iv", "nonce"}


def _iv_argument(call: ast.Call, names: dict, aead: set) -> ast.AST:
    """The IV or nonce passed to a cipher, or None if this is not a cipher call."""
    called = full_name(call.func, names)
    if PYCRYPTO_NEW.fullmatch(called):
        position = 2
    elif IV_FIRST.fullmatch(called):
        position = 0
    elif CHACHA.fullmatch(called):
        position = 1
    elif isinstance(call.func, ast.Attribute) and call.func.attr in ("encrypt", "decrypt"):
        owner = call.func.value
        made_here = isinstance(owner, ast.Call) and AEAD_CLASS.fullmatch(full_name(owner.func, names))
        if not made_here and getattr(owner, "id", getattr(owner, "attr", None)) not in aead:
            return None
        position = 0
    else:
        return None
    for keyword in call.keywords:
        if keyword.arg in IV_KEYWORDS:
            return keyword.value
    return call.args[position] if len(call.args) > position else None


def _aead_names(tree: ast.Module, names: dict) -> set:
    """Variables and attributes that hold an AESGCM, ChaCha20Poly1305, ... object."""
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Call):
            if AEAD_CLASS.fullmatch(full_name(node.value.func, names)):
                targets = getattr(node, "targets", None) or [node.target]
                found.update(getattr(target, "id", getattr(target, "attr", "")) for target in targets)
    return found - {""}


@rule("KS004")
def ks004_repeated_iv(name: str, language: str, text: str) -> Iterator[Finding]:
    """A fixed, key-derived or reused IV or nonce (Python)."""
    if language != "python" or not re.search(r"Crypto|cryptography", text):
        return
    tree = parse_python(text)
    names = imported_names(tree)
    aead, seen = _aead_names(tree, names), {}
    defaults = set()  # default arguments, which Python works out only once
    for node in ast.walk(tree):
        if isinstance(node, FUNCTIONS):
            defaults.update(id(value) for value in node.args.defaults + node.args.kw_defaults if value)
    lines, _ = line_index(text)
    problems = {}  # line -> message
    stack = [(tree, [_bindings(tree)], {})]
    while stack:
        node, scopes, attributes = stack.pop()
        if isinstance(node, ast.ClassDef):
            attributes = _attributes(node)
        if isinstance(node, FUNCTIONS):
            scopes = [*scopes, _bindings(node)]
        iv = _iv_argument(node, names, aead) if isinstance(node, ast.Call) else None
        if iv is not None:
            values, depth = _values_of(iv, scopes, attributes)
            # Point at the one place that needs to change: the assignment, if there is one.
            line = values[0].lineno if len(values) == 1 and values[0] is not None else iv.lineno
            once = len(values) == 1 and id(values[0]) in defaults
            if _is_fixed(iv, scopes, attributes, seen):
                problems[line] = FIXED_IV
            elif _from_key(iv) or (len(values) == 1 and _from_key(values[0])):
                problems[line] = KEY_IV
            elif (once or depth and depth == len(scopes) - 1) and any(_called(v) in RANDOM_CALLS for v in values):
                problems[line] = REUSED_IV
        stack.extend((child, scopes, attributes) for child in ast.iter_child_nodes(node))
    for line, message in sorted(problems.items()):
        yield Finding("KS004", "high", name, line, message, snippet_at(lines, line))
