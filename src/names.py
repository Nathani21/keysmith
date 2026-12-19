"""Helpers shared by the rules: names that look like passwords."""

import ast
import re

PASSWORD_WORDS = frozenset({"password", "passwd", "passphrase", "pwd", "pw", "pass"})

# A password word next to one of these names something that is not a password
# (a reset token, a length limit, a form label), so it is not flagged.
NOT_A_PASSWORD = frozenset(
    {"token", "reset", "url", "link", "hint", "policy", "length", "len", "min", "max",
     "label", "field", "regex", "pattern", "prompt", "file", "path", "hash", "hashed"}
)


def name_parts(identifier: str) -> list:
    """Split snake_case and camelCase into lowercase words."""
    return [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", identifier)]


def is_password_name(identifier: str) -> bool:
    """True for names like password, user_pwd, newPassword; false for passport."""
    parts = set(name_parts(identifier))
    return bool(parts & PASSWORD_WORDS) and not parts & NOT_A_PASSWORD


def mentions_password(source: str) -> bool:
    """True if any identifier or quoted key in a code fragment looks like a password."""
    return any(is_password_name(w) for w in re.findall(r"[A-Za-z_$][A-Za-z0-9_$]*", source))


def node_mentions_password(node: ast.AST) -> bool:
    """mentions_password for a Python expression; iterative, so long ones can't recurse too deep."""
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
