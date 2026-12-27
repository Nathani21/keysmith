"""Split names into words."""

import re


def name_parts(identifier: str) -> list:
    """Split snake_case and camelCase into lowercase words."""
    return [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", identifier)]
