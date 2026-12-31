"""Read argument lists, objects and the values behind names in JavaScript."""

import re

ASSIGNED = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?::[^=;,(){}]{1,60})?=(?![=>])\s*")
PARAMETERS = re.compile(
    r"(?:\b(if|while|switch|for)\s{0,9})?\(([^()]{0,300})\)\s*(?::[^=;{()]{0,60})?(?:=>|\{)|(?<![\w$])([\w$]+)\s*=>"
)
MARK = re.compile(r"[()\[\]{}'\",;\n]")
NUMBER = re.compile(r"(\d[\d_]*)(?:e(\d))?")
# A name with all its .b and [0], and what is done to it: a += 1, ++a, a.b = 1, or nothing.
# It always takes the whole chain, so a long one is read once.
WRITTEN = re.compile(
    r"(?:(\+\+|--)\s{0,9})?([A-Za-z_$][\w$]*)((?:\s*(?:\.\s*[\w$]+|\[[^\[\]]{0,60}\]))*)"
    r"\s*((?:[-+*/%&|^]|\*\*|<<|>>>?|&&|\|\||\?\?)=|\+\+|--|=(?![=>]))?"
)
# Characters read for one argument list, and brackets and commas read per file, so hostile files stay fast.
MAX_READ = 2000
MAX_SEARCHED = 300_000


class Reader:
    """Reads argument lists, objects and constants from plain_js() output."""

    def __init__(self, code: str) -> None:
        self.code, self.searched, self.constants = code, 0, {}
        for match in ASSIGNED.finditer(code):
            self.constants[match.group(1)] = -1 if match.group(1) in self.constants else match.end()
        for match in re.finditer(r"\bfunction\s+([\w$]+)", code):
            self.constants.setdefault(match.group(1), match.start())
        for match in WRITTEN.finditer(code):
            before, name, chain, after = match.groups()
            if before or after and (chain or after != "="):  # the first value no longer holds
                self.constants[name] = -1
        for match in PARAMETERS.finditer(code):
            for name in (match.group(2) or match.group(3) or "").split(","):
                if "=" not in name and not match.group(1):  # a default counts
                    self.constants[name.split(":")[0].strip(" ?\n")] = -1

    def pieces(self, start: int, one_value: bool = False, text: str = "") -> list:
        """Texts between top-level commas, up to the closing bracket; or only the value that starts here."""
        code, found, depth, begin, quoted = text or self.code, [], 0, start, ""
        for match in MARK.finditer(code, start, start + MAX_READ):
            self.searched += 1
            if self.searched > MAX_SEARCHED:
                return []
            char = match.group()
            if quoted:
                quoted = "" if char == quoted else quoted
            elif char in "'\"":
                quoted = char
            elif char in "([{":
                depth += 1
            elif char in ")]}":
                depth -= 1
                if depth < 0:
                    return found + [code[begin : match.start()].strip()]
            elif not depth and (char == "," or one_value and (char == ";" or code[begin : match.start()].strip())):
                found.append(code[begin : match.start()].strip())
                begin = match.end()
                if one_value:
                    return found
        return found + [code[begin:].strip()] if start + MAX_READ >= len(code) else []

    def follow(self, text: str) -> str:
        """The value behind a name; "" if it is not known."""
        for _ in range(5):
            text = re.sub(r"\s+as\s+[\w$.]+\s*\Z", "", text)
            if not re.fullmatch(r"[A-Za-z_$][\w$]*", text):
                return text
            start = self.constants.get(text, -1)
            text = (self.pieces(start, one_value=True) or [""])[0] if start >= 0 else ""
        return ""

    def number(self, text: str) -> int:
        """600_000, 6e5, 2 ** 14, 1 << 14, 100 * 1000 or a name for one; None if it is not known."""
        text = self.follow(text)
        parts = re.fullmatch(r"([\w$]+)\s*(\*\*|<<|\*)\s*([\w$]+)", text)
        if parts:
            left, right = (self._plain(self.follow(part)) for part in (parts.group(1), parts.group(3)))
            sign = parts.group(2)
            if left is None or right is None or sign != "*" and right > 40 or left > 2**40:
                return None
            if sign == "<<":  # 32 bits
                return (left << right % 32) % 2**32
            return left * right if sign == "*" else left**right
        return self._plain(text)

    @staticmethod
    def _plain(text: str) -> int:
        match = NUMBER.fullmatch(text)
        return int(match.group(1).replace("_", "")[:15]) * 10 ** int(match.group(2) or 0) if match else None

    def options(self, text: str) -> dict:
        """{iterations: "1000", ...} for an object literal or a name for one; None if it cannot be read."""
        text = self.follow(text)
        if not text.startswith("{") or "..." in text:
            return None
        found = {}
        for piece in self.pieces(1, text=text):
            name, colon, value = piece.partition(":")
            found[name.strip(" '\"\n")] = value.strip() if colon else name.strip()
        return found or None  # nothing read: too long
