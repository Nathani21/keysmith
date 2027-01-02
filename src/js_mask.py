"""Blank out comments, strings and regex literals in JavaScript, so rules match only code."""

import re

JS_TEMPLATE = re.compile(r"\\.|`|\$\{", re.S)
JS_SKIP = re.compile(r"//[^\n\r]*|/\*.*?(?:\*/|\Z)|'(?:\\.|[^'\\\n\r])*'?|\"(?:\\.|[^\"\\\n\r])*\"?|`|[{}]"
    r"|/(?:\\.|\[(?:\\.|[^\]\\\n\r]){0,200}\]|[^/\\\[\n\r]){1,200}/", re.S)
# What comes before a regex literal; after a name, number or closing bracket, "/" divides.
JS_BEFORE_REGEX = re.compile(r"(?:^|[(,=:\[!&|?;+*%~^-]|=>|\b(?:return|typeof|case))\s*\Z")


def _blank(text: str, keep: str = "") -> str:
    """Spaces instead of everything but line ends and the kept characters."""
    return re.sub(rf"[^\r\n{keep}]", " ", text)


def plain_js(text: str) -> str:
    """The code with comments, and punctuation inside strings, blanked; offsets unchanged.

    Code in a template literal's ${...} is kept, as if in round brackets.

    modes holds "text" for a template literal, or the brace depth inside its ${...}.
    """
    out, i = [], 0
    modes = []
    while i < len(text):
        in_template = bool(modes) and modes[-1] == "text"
        match = (JS_TEMPLATE if in_template else JS_SKIP).search(text, i)
        between = text[i : match.start() if match else len(text)]
        out.append(_blank(between, r"\w") if in_template else between)
        if not match:
            break
        found, i = match.group(), match.end()
        if found == "`":
            modes.pop() if in_template else modes.append("text")
            found = "'"
        elif found == "${":
            modes.append(0)
            found = " ("
        elif found == "{" and modes:
            modes[-1] += 1
        elif found == "}" and modes:
            if modes[-1] == 0:
                modes.pop()
                found = ")"
            else:
                modes[-1] -= 1
        elif found[0] in "'\"" and len(found) > 1:
            found = found[0] + _blank(found[1:-1], r"\w") + found[-1]
        elif found[0] == "/" and found[1] not in "/*" and not JS_BEFORE_REGEX.search("".join(out[-3:])[-40:]):
            found, i = "/", match.start() + 1
        elif found[0] in "/\\":
            found = _blank(found)
        out.append(found)
    return "".join(out)
