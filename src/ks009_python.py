"""KS009 for Python: JWTs accepted without a proper check, or made to last for ever."""

import ast
import re
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from python_imports import full_name, imported_names
from python_scopes import Scopes
from python_tree import parse_python
from python_values import constants_in, follow
from skipped_paths import TEST_FILE

NOT_CHECKED = "the token's signature is not checked, so anyone can write one; decode it with the key"
UNSIGNED = 'the "none" algorithm means no signature, so anyone can write a token; use HS256, RS256 or EdDSA'
TOKEN_CHOOSES = "the token itself chooses how it is checked; name the algorithm in the code"
NOT_PINNED = 'this accepts algorithms you did not choose; pass a list such as algorithms=["HS256"]'
MIXED = "HS and public-key algorithms together let the public key sign tokens; allow one"
NEVER_EXPIRES = 'this token never expires, so a stolen one works for ever; add an "exp" claim'
EXPIRY_IGNORED = "expired tokens are accepted, so a stolen one works for ever; keep the check on"

DECODE = re.compile(r"(?:jose\.)?jwt\.decode(?:_complete)?|jose\.jws\.verify")
ENCODE = re.compile(r"(?:jose\.)?jwt\.encode")
UNVERIFIED = re.compile(r"jose\.jw[ts]\.get_unverified_claims")
RANK = ("high", "medium")
MAX_ITEMS = 100  # entries read from one dictionary or list, so hostile files stay fast


def _argument(call: ast.Call, position: int, name: str) -> ast.AST:
    """An argument given by name or by position; None if it is not there."""
    named = [keyword.value for keyword in call.keywords if keyword.arg == name]
    return (named or call.args[position : position + 1] or [None])[0]


def _where(node: ast.AST, scope: int, scopes: Scopes) -> tuple:
    """(scope, "", "p") for p and (0, "self", "p") for self.p; None for anything else."""
    if isinstance(node, ast.Name):
        return scopes.home(node.id, scope), "", node.id
    if not isinstance(node, ast.Attribute):
        return None
    return 0, getattr(node.value, "id", "") or getattr(node.value, "attr", ""), node.attr


def _changed_places(scopes: Scopes) -> set:
    """Places of dictionaries that are filled in later: p["exp"] = ..., p.update(...), p |= ..."""
    changed = set()
    for node, scope in scopes.nodes:
        is_entry = isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Store)
        if is_entry or isinstance(node, ast.Attribute) and node.attr in ("update", "setdefault"):
            changed.add(_where(node.value, scope, scopes))
        elif isinstance(node, (ast.AugAssign, ast.Assign)):  # after payload = claims, a change to one changes both
            changed.add(_where(getattr(node, "target", node.value), scope, scopes))
    return changed - {None}


def _entries(node: ast.AST, constants: dict) -> dict:
    """{"exp": value, ...} for a dictionary written in the file; None if it cannot be read."""
    node = follow(node, constants)
    if len(getattr(node, "keywords", None) or getattr(node, "keys", None) or ()) > MAX_ITEMS:
        return None
    if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "dict" and not node.args:
        found = {keyword.arg: keyword.value for keyword in node.keywords}
        return None if None in found else found
    if not isinstance(node, ast.Dict) or not all(isinstance(key, ast.Constant) for key in node.keys):
        return None
    return {key.value: value for key, value in zip(node.keys, node.values)}


def _is_off(node: ast.AST, constants: dict) -> bool:
    node = follow(node, constants)
    return isinstance(node, ast.Constant) and node.value is False


def _algorithm_problem(node: ast.AST, names: dict, constants: dict) -> tuple:
    """(severity, message) for the algorithms a token may use, or None."""
    node = follow(node, constants)
    if isinstance(node, ast.Call) and full_name(node.func, names).endswith("get_default_algorithms"):
        return "medium", NOT_PINNED
    items = node.elts if isinstance(node, (ast.List, ast.Tuple, ast.Set)) else [node]
    families = set()
    for item in items[:MAX_ITEMS]:
        item = follow(item, constants)
        key = item.slice if isinstance(item, ast.Subscript) else None
        if isinstance(item, ast.Call) and getattr(item.func, "attr", "") == "get" and item.args:
            key = item.args[0]
        if getattr(key, "value", "") == "alg":  # header["alg"], header.get("alg"); a key's own "alg" is fine
            source = item.value if isinstance(item, ast.Subscript) else item.func.value
            if "header" in (ast.unparse(source) + ast.unparse(follow(source, constants) or source)).lower():
                return "high", TOKEN_CHOOSES
        name = getattr(item, "value", "") if isinstance(item, ast.Constant) else ""
        if isinstance(name, str) and name:
            if name.lower() == "none":
                return "high", UNSIGNED
            families.add(name.upper().startswith("HS"))
    return ("medium", MIXED) if len(families) == 2 else None


def _decode_problem(call: ast.Call, called: str, changed: set, scope: int, scopes: Scopes, names: dict, constants: dict) -> tuple:
    """(severity, message) for reading a token, or None."""
    jws = called == "jose.jws.verify"  # its fourth argument is verify, not options
    options = _argument(call, 99 if jws else 3, "options")
    settings = {} if options is None else _entries(scopes.dictionary(options, scope), constants)
    if _where(options, scope, scopes) in changed:
        settings = None
    if _is_off(_argument(call, 3 if jws else 99, "verify"), constants) or settings and _is_off(
        settings.get("verify_signature"), constants
    ):
        return "high", NOT_CHECKED
    algorithms = _argument(call, 2, "algorithms")
    if algorithms is not None:
        known = follow(algorithms, constants)
        problem = _algorithm_problem(algorithms, names, constants)
        if isinstance(known, ast.Constant) and known.value is None:
            problem = "medium", NOT_PINNED
        if problem:
            return problem
    elif settings is not None and not any(keyword.arg is None for keyword in call.keywords):
        if not any(isinstance(arg, ast.Starred) for arg in call.args):
            return "medium", NOT_PINNED
    return ("medium", EXPIRY_IGNORED) if settings and _is_off(settings.get("verify_exp"), constants) else None


def _encode_problem(call: ast.Call, changed: set, scope: int, scopes: Scopes, constants: dict) -> tuple:
    """(severity, message) for making a token, or None."""
    algorithm = _argument(call, 2, "algorithm")
    known = follow(algorithm, constants)
    if isinstance(known, ast.Constant):
        key = follow(_argument(call, 1, "key"), constants)
        # PyJWT 2.7 and 2.15: algorithm=None without a key makes an unsigned token; 2.10.1 uses HS256
        no_key = isinstance(key, ast.Constant) and not key.value
        if str(known.value).lower() == "none" and (known.value is not None or no_key):
            return "high", UNSIGNED
    payload = _argument(call, 0, "payload") or _argument(call, 0, "claims")
    if _where(payload, scope, scopes) in changed:
        return None
    claims = _entries(scopes.dictionary(payload, scope), constants)
    return ("medium", NEVER_EXPIRES) if claims is not None and "exp" not in claims else None


@rule("KS009")
def ks009_jwt(name: str, language: str, text: str) -> Iterator[Finding]:
    """A JWT that is not checked properly, or never expires (Python)."""
    if language != "python" or TEST_FILE.search(name) or not re.search(r"\bjw[ts]\b|\bjose\b", text):
        return
    tree = parse_python(text)
    names, constants = imported_names(tree), constants_in(tree)
    found, verified = [], False
    scopes = Scopes(tree)
    changed = _changed_places(scopes)
    for node, scope in scopes.nodes:
        called = full_name(node.func, names) if isinstance(node, ast.Call) else ""
        problem = None
        if DECODE.fullmatch(called):
            problem = _decode_problem(node, called, changed, scope, scopes, names, constants)
            verified = verified or not problem or problem[1] != NOT_CHECKED
        elif ENCODE.fullmatch(called):
            problem = _encode_problem(node, changed, scope, scopes, constants)
        elif UNVERIFIED.fullmatch(called):
            problem = "high", NOT_CHECKED
        if problem:
            found.append((node.lineno, *problem))
    lines, _ = line_index(text)
    by_line = {}
    for line, severity, message in found:
        if message == NOT_CHECKED and verified:
            severity = "medium"  # the file also checks tokens: this may be a first look at the issuer
        by_line.setdefault(line, []).append((RANK.index(severity), message))
    for line, problems in sorted(by_line.items()):
        rank, message = min(problems)
        yield Finding("KS009", RANK[rank], name, line, message, snippet_at(lines, line))
