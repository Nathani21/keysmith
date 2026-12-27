"""KS006 for Python: secrets compared with == or !=."""

import ast
import re
from typing import Iterator

from compared_names import must_hide_timing
from core import Finding, line_index, rule, snippet_at
from python_imports import full_name, imported_names
from python_tree import parse_python
from skipped_paths import TEST_FILE
from words import name_parts

UNSAFE = (  # {} is the operator
    " is compared with {}, which stops at the first difference, so the time it takes can reveal the value; "
    "use hmac.compare_digest()"
)
MAKES_MAC = re.compile(r"hmac\.(?:new|digest|HMAC)")
# value.method() is still the same secret in another form
SAME_VALUE = frozenset(
    "decode digest encode finalize hex hexdigest lower removeprefix replace rstrip strip upper".split()
)
WRAPPERS = frozenset("b64encode bytes hexlify str urlsafe_b64encode standard_b64encode".split())
CHANGES = frozenset({"self", "other", "old", "new", "prev", "previous"})


def _parts(node: ast.AST) -> list:
    """The values a compared expression is built from: for f"Bearer {KEY}" that is KEY."""
    found, stack = [], [node]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Call):
            called = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
            if called in SAME_VALUE and isinstance(node.func, ast.Attribute):
                stack.append(node.func.value)
                if isinstance(node.func.value, ast.Name) and node.args:
                    found.append(node)  # hmac.digest(key, ...) is a call to the module
                continue
            if called in WRAPPERS and node.args:
                stack.append(node.args[0])
                continue
        elif isinstance(node, ast.JoinedStr):
            stack.extend(part.value for part in node.values if isinstance(part, ast.FormattedValue))
            continue
        elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            stack.extend([node.left, node.right])
            continue
        elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
            stack.append(node.value)
            continue
        found.append(node)
    return found


def _name(node: ast.AST) -> str:
    """api_key for api_key, user.api_key, data["api_key"] and headers.get("api_key")."""
    if isinstance(node, ast.Subscript):
        node = node.slice
    elif isinstance(node, ast.Call) and node.args:
        if (getattr(node.func, "attr", None) or getattr(node.func, "id", None)) in ("get", "getenv", "get_header"):
            node = node.args[0]
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else ""
    return getattr(node, "id", None) or getattr(node, "attr", None) or ""


def _is_mac(node: ast.AST, names: dict, macs: set) -> bool:
    """Is this value an HMAC made in this file?"""
    return any(
        isinstance(part, ast.Call) and MAKES_MAC.fullmatch(full_name(part.func, names))
        or isinstance(part, (ast.Name, ast.Attribute)) and ast.unparse(part) in macs
        for part in _parts(node)
    )


def _is_plain(node: ast.AST) -> bool:
    """A literal, or a constant such as Method.PLAIN: nothing to learn from how long the comparison takes."""
    if isinstance(node, (ast.Name, ast.Attribute)) and _name(node).isupper():
        return not must_hide_timing(_name(node), False)
    return isinstance(node, (ast.Constant, ast.List, ast.Tuple, ast.Dict, ast.Set, ast.Compare))


def _looks_for_change(left: ast.AST, right: ast.AST) -> bool:
    """self.secret == other.secret"""
    if not (isinstance(left, ast.Attribute) and isinstance(right, ast.Attribute) and left.attr == right.attr):
        return False
    owners = [name_parts(_name(side.value))[:1] for side in (left, right)]
    return all(owner and owner[0] in CHANGES for owner in owners)


@rule("KS006")
def ks006_timing(name: str, language: str, text: str) -> Iterator[Finding]:
    """An HMAC, token, key or signature compared with == or != (Python)."""
    if language != "python" or TEST_FILE.search(name) or not re.search(r"[!=]=", text):
        return
    if not re.search(r"hmac|secret|token|key|passw|passphrase", text, re.I):
        return
    tree = parse_python(text)
    nodes, names = list(ast.walk(tree)), imported_names(tree)
    uses_hmac = "hmac" in text.lower()
    macs = set()
    if uses_hmac:
        for node in sorted((n for n in nodes if isinstance(n, ast.Assign)), key=lambda n: n.lineno):
            if _is_mac(node.value, names, macs):
                macs.update(ast.unparse(target) for target in node.targets)
    lines, _ = line_index(text)
    reported = set()
    for node in nodes:
        if not isinstance(node, ast.Compare) or not isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            continue
        left, right = node.left, node.comparators[0]
        if _is_plain(left) or _is_plain(right) or _looks_for_change(left, right):
            continue
        made_here = [_is_mac(side, names, macs) for side in (left, right)]
        if all(made_here):
            continue  # making an HMAC of both values first is a safe way to compare them
        if any(made_here):
            what = "an HMAC"
        elif any(must_hide_timing(_name(part), uses_hmac) for part in _parts(left) + _parts(right)):
            what = "a secret"
        else:
            continue
        if node.lineno not in reported:
            reported.add(node.lineno)
            operator = "==" if isinstance(node.ops[0], ast.Eq) else "!="
            message = what + UNSAFE.format(operator)
            yield Finding("KS006", "medium", name, node.lineno, message, snippet_at(lines, node.lineno))
