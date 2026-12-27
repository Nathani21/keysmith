"""Parse Python source once per file, and say why a file cannot be parsed."""

import ast
import functools

from core import SOURCE_CHECKS


@functools.lru_cache(maxsize=4)
def parse_python(text: str) -> ast.Module:
    """Parse Python once per file; every Python rule shares the tree."""
    return ast.parse(text)


def _python_problem(text: str) -> str:
    try:
        parse_python(text)
    except RecursionError:
        return "too deeply nested to parse"
    except (SyntaxError, ValueError) as error:
        line = getattr(error, "lineno", None)
        return "not valid Python 3" + (f" (line {line})" if line else "")
    return ""


SOURCE_CHECKS["python"] = _python_problem
