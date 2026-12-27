"""Helpers shared by the rules: names that look like passwords."""

from words import name_parts

PASSWORD_WORDS = frozenset({"password", "passwd", "passphrase", "pwd", "pw", "pass"})

# Next to a password word, these mean something else: a reset token, a label.
NOT_A_PASSWORD = frozenset(
    {"token", "reset", "url", "link", "hint", "policy", "length", "len", "min", "max",
     "label", "field", "regex", "pattern", "prompt", "file", "path", "hash", "hashed"}
)


def is_password_name(identifier: str) -> bool:
    """True for names like password, user_pwd, newPassword; false for passport."""
    parts = set(name_parts(identifier))
    return bool(parts & PASSWORD_WORDS) and not parts & NOT_A_PASSWORD
