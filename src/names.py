"""Helpers shared by the rules: names that look like passwords."""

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
