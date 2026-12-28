"""KS006 for Python: secrets compared with == or !=."""

import ast
import bisect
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
        elif isinstance(node, ast.NamedExpr):
            stack.append(node.value)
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


def _path(node: ast.AST, owners: dict) -> str:
    """self.mac belongs to its class, so another class's self.mac is another name."""
    path = ast.unparse(node)
    return f"{owners.get(id(node))}:{path}" if path.startswith(("self.", "cls.")) else path


def _owners(nodes: list) -> dict:
    """id of a node -> number of the innermost class around it."""
    owners = {}
    for number, node in enumerate(nodes):  # outer classes come first
        if isinstance(node, ast.ClassDef):
            owners.update((id(inner), number) for inner in ast.walk(node))
    return owners


def _is_mac(node: ast.AST, names: dict, owners: dict, bindings: dict, where: tuple) -> bool:
    """Is this value an HMAC made in this file, at this (line, column)?"""
    for part in _parts(node):
        if isinstance(part, ast.Call) and MAKES_MAC.fullmatch(full_name(part.func, names)):
            return True
        if isinstance(part, (ast.Name, ast.Attribute)):
            given = bindings.get(_path(part, owners), [])
            before = bisect.bisect_left(given, (where, False))
            # the last value given above; self.mac may also be given in a method further down
            if before and given[before - 1][1] or not before and isinstance(part, ast.Attribute) and any(
                is_mac for _, is_mac in given
            ):
                return True
    return False


def _bindings(nodes: list, names: dict, owners: dict) -> dict:
    """Name -> [((line, column), is it an HMAC?)] for each value or parameter it is given, in order."""
    given, assigned = [], set()  # (position, order, name or target, value), ids of targets with a known value
    for node in nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr, ast.AugAssign)):
            value = node.value
            if isinstance(node, ast.AugAssign):  # e += x is e = e + x
                value = ast.copy_location(ast.BinOp(node.target, ast.Add(), value), node)
            for target in getattr(node, "targets", None) or [node.target]:
                assigned.add(id(target))
                if value:  # "e: bytes" alone gives nothing
                    given.append(((node.end_lineno, node.end_col_offset), 1, target, value))
        elif isinstance(node, ast.arg):
            given.append(((node.lineno, node.col_offset), 0, node.arg, None))
        elif isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Store) and id(node) not in assigned:
            given.append(((node.lineno, node.col_offset), 0, node, None))
    bindings = {}
    for where, _, target, value in sorted(given, key=lambda item: item[:2]):
        path = target if isinstance(target, str) else _path(target, owners)
        is_mac = value is not None and _is_mac(value, names, owners, bindings, (value.lineno, value.col_offset))
        bindings.setdefault(path, []).append((where, is_mac))
    return bindings


def _is_plain(node: ast.AST) -> bool:
    """A literal: nothing to learn from how long the comparison takes."""
    return isinstance(node, (ast.Constant, ast.List, ast.Tuple, ast.Dict, ast.Set, ast.Compare))


def _is_constant(node: ast.AST) -> bool:
    """Method.PLAIN, but not API_KEY."""
    name = _name(node) if isinstance(node, (ast.Name, ast.Attribute)) else ""
    return name.isupper() and not must_hide_timing(name, False)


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
    owners = _owners(nodes) if uses_hmac else {}
    bindings = _bindings(nodes, names, owners) if uses_hmac else {}
    lines, _ = line_index(text)
    reported = set()
    for node in nodes:
        if not isinstance(node, ast.Compare) or node.lineno in reported:
            continue
        operands = [node.left, *node.comparators]
        for left, operator, right in zip(operands, node.ops, operands[1:]):
            if not isinstance(operator, (ast.Eq, ast.NotEq)):
                continue
            if _is_plain(left) or _is_plain(right) or _looks_for_change(left, right):
                continue
            where = node.lineno, node.col_offset
            made_here = [_is_mac(side, names, owners, bindings, where) for side in (left, right)]
            if all(made_here):
                continue  # making an HMAC of both values first is a safe way to compare them
            if any(made_here):
                what = "an HMAC"
            elif _is_constant(left) or _is_constant(right):
                continue
            elif any(must_hide_timing(_name(part), uses_hmac) for part in _parts(left) + _parts(right)):
                what = "a secret"
            else:
                continue
            reported.add(node.lineno)
            message = what + UNSAFE.format("==" if isinstance(operator, ast.Eq) else "!=")
            yield Finding("KS006", "medium", name, node.lineno, message, snippet_at(lines, node.lineno))
            break
