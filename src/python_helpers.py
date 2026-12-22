"""Helpers for the Python rules, which read source with ast."""

import ast
import re

from names import is_password_name


def node_mentions_password(node: ast.AST) -> bool:
    """True if a name or key in the expression looks like a password. Iterative: long ones can't recurse too deep."""
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            word = child.id
        elif isinstance(child, ast.Attribute):
            word = child.attr
        elif isinstance(child, ast.Constant) and isinstance(child.value, str):
            word = child.value if re.fullmatch(r"[A-Za-z_][\w-]{0,63}", child.value) else ""
        else:
            continue
        if is_password_name(word.replace("-", "_")):
            return True
    return False
