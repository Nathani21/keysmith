"""Where a JavaScript function's own parameter hides an outer name."""

import re

FUNCTION_START = re.compile(
    r"(?:\b(if|while|switch|for|catch|with)\s{0,9})?\(([^()]{0,300})\)\s*(?::[^=;{()]{0,60})?(?:=>|\{)|(?<![\w$])([\w$]+)\s*=>"
)
BODY_MARK = re.compile(r"[()\[\]{},;\n]")
MAX_BODY = 5000  # characters read to find the end of one function
MAX_BODIES = 1000  # functions read per file, so hostile files stay fast


def _body_end(code: str, start: int) -> int:
    """Where the function body ends that starts here: after "{" or after "=>"."""
    is_block = code[start - 1] == "{"
    if not is_block:
        start = re.compile(r"\s*").match(code, start).end()
    depth = int(is_block)
    for match in BODY_MARK.finditer(code, start, start + MAX_BODY):
        mark = match.group()
        if not depth and mark in ",;\n":
            return match.start()
        depth += (mark in "([{") - (mark in ")]}")
        if depth < is_block:
            return match.start()
    return start + MAX_BODY


def hidden_parts(code: str, names: set) -> dict:
    """{name: [(start, end)]}: the function bodies in which a parameter has one of these names."""
    hidden, count = {}, 0
    for match in FUNCTION_START.finditer(code):
        keyword, listed, alone = match.groups()
        if keyword:
            continue
        # the first word of each: fn in "fn = sign", h in "h: Hash"
        words = [re.match(r"[\s{\[.]*([\w$]*)", part).group(1) for part in (alone or listed).split(",")]
        for name in names.intersection(words):
            count += 1
            if count > MAX_BODIES:
                return hidden
            hidden.setdefault(name, []).append((match.end(), _body_end(code, match.end())))
    return hidden


def is_hidden(hidden: dict, name: str, offset: int) -> bool:
    return any(start <= offset < end for start, end in hidden.get(name, ()))
