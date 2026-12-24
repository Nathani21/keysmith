"""Helpers for the JavaScript and TypeScript rules, which read source with regular expressions."""

import bisect
import re

from names import is_password_name

# Longest argument list read after a JS hash call, in characters.
MAX_JS_ARGS = 2000


def call_arguments(text: str, open_paren: int) -> str:
    """Text between "(" and its matching ")"; ignores parens in '...' and "...", stops at MAX_JS_ARGS."""
    depth, quote, i = 0, None, open_paren
    end = min(len(text), open_paren + MAX_JS_ARGS)
    while i < end:
        char = text[i]
        if quote:
            if char == "\\":
                i += 1
            elif char == quote:
                quote = None
        elif char in "'\"":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1 : i]
        i += 1
    return text[open_paren + 1 : end]


def line_of(starts: list, offset: int) -> int:
    """1-based line number of a character offset."""
    return bisect.bisect_right(starts, offset)


def mentions_password(source: str) -> bool:
    """True if any identifier or quoted key in a code fragment looks like a password."""
    return any(is_password_name(w) for w in re.findall(r"[A-Za-z_$][A-Za-z0-9_$]*", source))
