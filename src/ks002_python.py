"""KS002 for Python: tokens, codes, keys and salts made with a predictable random generator."""

import ast
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from python_tree import parse_python
from secret_names import in_secret_context

KS002_MESSAGE = "{call} is predictable, so an attacker can guess this value; use the secrets module"

RANDOM_FUNCTIONS = frozenset(
    {"random", "randint", "randrange", "choice", "choices", "sample", "getrandbits", "randbytes",
     "uniform", "shuffle", "integers", "bytes", "rand", "permutation"}
)


SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


def _weak_import(node: ast.AST, alias: ast.alias) -> str:
    """What an import binds: 'module', 'numpy', 'class', a function such as 'random.choice', or ''."""
    module = getattr(node, "module", None)
    if (module, alias.name) in {(None, "random"), ("numpy", "random")}:
        return "module"
    if module in ("random", "numpy.random"):
        if alias.name == "Random":
            return "class"
        return f"{module}.{alias.name}" if alias.name in RANDOM_FUNCTIONS else ""
    if module is None and alias.name.split(".")[0] == "numpy":
        return "module" if alias.name == "numpy.random" and alias.asname else "numpy"
    return ""


def _weak_names(scope: ast.AST, outer: dict) -> dict:
    """Names for predictable generators visible in a scope, given those around it.

    A name also bound to anything else in the same scope is left out, for
    example random = random.SystemRandom(), which is secure.
    """
    weak, rebound, assigned = {}, set(), []
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                local, kind = alias.asname or alias.name.split(".")[0], _weak_import(node, alias)
                if kind:
                    weak[local] = kind
                else:
                    rebound.add(local)
        elif isinstance(node, ast.arg):
            rebound.add(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            rebound.add(node.name)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            rebound.add(node.id)
        elif isinstance(node, ast.Assign) and all(isinstance(t, ast.Name) for t in node.targets):
            assigned.append(node)  # rng = random.Random(), decided once every import is known
            continue
        if not isinstance(node, SCOPES + (ast.ClassDef,)):
            stack.extend(ast.iter_child_nodes(node))
    known = {**outer, **weak}
    for node in assigned:
        for target in node.targets:
            if _is_generator(node.value, known):
                weak[target.id] = "module"
            else:
                rebound.add(target.id)
    if not weak and not rebound & outer.keys():
        return outer
    return {name: kind for name, kind in {**outer, **weak}.items() if name not in rebound}


def _is_generator(node: ast.AST, weak: dict) -> bool:
    """random.Random(...) or Random(...). SystemRandom is secure, so it does not count."""
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr == "Random":
        return isinstance(func.value, ast.Name) and weak.get(func.value.id) == "module"
    return isinstance(func, ast.Name) and weak.get(func.id) == "class"


def _weak_call(call: ast.Call, weak: dict) -> str:
    """How to name this call in the report if it is a predictable random call, else ''."""
    func = call.func
    if isinstance(func, ast.Name):
        kind = weak.get(func.id, "")
        return f"{kind}()" if "." in kind else ""
    if not isinstance(func, ast.Attribute) or func.attr not in RANDOM_FUNCTIONS:
        return ""
    owner = func.value
    if isinstance(owner, ast.Name) and weak.get(owner.id) == "module":
        return f"{owner.id}.{func.attr}()"
    if isinstance(owner, ast.Attribute) and owner.attr == "random" and isinstance(owner.value, ast.Name):
        return f"numpy.random.{func.attr}()" if weak.get(owner.value.id) == "numpy" else ""
    return f"random.Random().{func.attr}()" if _is_generator(owner, weak) else ""


def _stored_as(targets: list) -> list:
    """Names a value is stored under: x, obj.x, data['x'] and tuples of those."""
    names, stack = [], list(targets)
    while stack:
        target = stack.pop()
        if isinstance(target, ast.Name):
            names.append(target.id)
        elif isinstance(target, ast.Attribute):
            names.append(target.attr)
        elif isinstance(target, ast.Subscript):
            stack.append(target.slice)
        elif isinstance(target, ast.Constant) and isinstance(target.value, str):
            names.append(target.value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            stack.extend(target.elts)
    return names


def _is_harmless(node: ast.AST, weak: dict) -> bool:
    """Places where a random value cannot become the secret: comparisons, sleeps, secrets.*(length)."""
    if isinstance(node, ast.Compare):
        return True
    func = getattr(node, "func", None)
    called = getattr(func, "attr", getattr(func, "id", ""))
    owner = getattr(getattr(func, "value", None), "id", "")
    return called in {"sleep", "urandom", "token_hex", "token_bytes", "token_urlsafe"} or (
        owner == "secrets" and owner not in weak
    )


@rule("KS002")
def ks002_insecure_randomness(name: str, language: str, text: str) -> Iterator[Finding]:
    """random or numpy.random used to make a token, code, key, salt or password (Python)."""
    if language != "python" or "random" not in text:
        return
    tree = parse_python(text)
    lines, _ = line_index(text)
    seen = set()
    # (node, names its value is stored under, enclosing function, predictable generators in scope)
    stack = [(tree, [], "", _weak_names(tree, {}))]
    while stack:
        node, targets, function, weak = stack.pop()
        if _is_harmless(node, weak):
            continue
        if isinstance(node, ast.Call):
            call = _weak_call(node, weak)
            if call and node.lineno not in seen and in_secret_context(targets, function):
                seen.add(node.lineno)
                yield Finding("KS002", "high", name, node.lineno,
                              KS002_MESSAGE.format(call=call), snippet_at(lines, node.lineno))
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                stack.append((value, _stored_as([key]) or targets, function, weak))
            continue
        if isinstance(node, SCOPES):
            weak = _weak_names(node, weak)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            targets, function = [], node.name
        elif isinstance(node, ast.ClassDef):
            targets, function = [], ""
        elif isinstance(node, ast.Assign):
            targets = _stored_as(node.targets)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            targets = _stored_as([node.target])
        elif isinstance(node, ast.keyword) and node.arg:
            targets = [node.arg]
        children = ast.iter_child_nodes(node)
        if getattr(getattr(node, "func", None), "attr", "") == "format":
            # "...{value}".format(value=x): x ends up in the text, whatever the argument is called
            children = [node.func, *node.args, *(keyword.value for keyword in node.keywords)]
        stack.extend((child, targets, function, weak) for child in children)
