"""Where a JavaScript function's own parameter hides an outer name."""

import bisect
import re

FUNCTION_START = re.compile(
    r"(?:\b(if|while|switch|for|catch|with)\s{0,9})?\(([^()]{0,300})\)\s*(?::[^=;{()]{0,60})?(?:=>|\{)|(?<![\w$])([\w$]+)\s*=>"
)
BODY_MARK = re.compile(r"[()\[\]{},;\n]")


def hidden_parts(code: str, names: set) -> dict:
    """{name: [start, end, start, end, ...]}: the function bodies in which a parameter has one of these names."""
    starts = {}
    for match in FUNCTION_START.finditer(code):
        keyword, listed, alone = match.groups()
        # the first word of each: fn in "fn = sign", h in "h: Hash"
        words = [re.match(r"[\s{\[.]*([\w$]*)", part).group(1) for part in (alone or listed).split(",")]
        own = names.intersection(words)
        if own and not keyword:
            start = match.end() - (match.group()[-1] == "{")
            starts[re.compile(r"\s*").match(code, start).end()] = own
    hidden, active = {name: [] for name in names}, dict.fromkeys(names, 0)

    def change(own: set, step: int, offset: int) -> None:
        for name in own:
            active[name] += step
            if active[name] == (step > 0):  # the outermost body with this name
                hidden[name].append(offset)

    # One pass over the brackets. An open one holds the body that ends with it, and the short bodies inside it.
    waiting, stack = sorted(starts, reverse=True), [((), [])]
    for match in BODY_MARK.finditer(code) if starts else ():
        mark, offset, block = match.group(), match.start(), ()
        while waiting and waiting[-1] <= offset:
            start = waiting.pop()
            change(starts[start], 1, start)
            if start == offset and mark == "{":
                block = starts[start]
            else:
                stack[-1][1].append(starts[start])  # h => h.digest()
        if mark in "([{":
            stack.append((block, []))
            continue
        while stack[-1][1]:
            change(stack[-1][1].pop(), -1, offset)
        if mark in ")]}" and len(stack) > 1:
            change(stack.pop()[0], -1, offset)
    return hidden


def is_hidden(hidden: dict, name: str, offset: int) -> bool:
    return bisect.bisect_right(hidden[name], offset) % 2 == 1
