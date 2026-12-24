"""KS002 for Python: tokens, codes, keys and salts made with a predictable random generator."""

import ast
from typing import Iterator

from core import Finding, line_index, parse_python, rule, snippet_at
from secret_names import in_secret_context

KS002_MESSAGE = "{call} is predictable, so an attacker can guess this value; use the secrets module"

RANDOM_FUNCTIONS = frozenset(
    {"random", "randint", "randrange", "choice", "choices", "sample", "getrandbits", "randbytes",
     "uniform", "shuffle", "integers", "bytes", "rand", "permutation"}
)


def _weak_sources(tree: ast.Module) -> dict:
    """Names in the file for predictable generators: 'module', 'numpy', 'class' or 'function'.

    A name that is also bound to anything else in the file is left out, for
    example random = random.SystemRandom(), which is secure.
    """
    weak, rebound = {}, set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            module = getattr(node, "module", None)
            for alias in node.names:
                local, kind = alias.asname or alias.name.split(".")[0], None
                if module == "random":
                    kind = {"Random": "class"}.get(alias.name, "function" if alias.name in RANDOM_FUNCTIONS else None)
                elif (module, alias.name) in {(None, "random"), ("numpy", "random")}:
                    kind = "module"
                elif module is None and alias.name == "numpy.random" and alias.asname:
                    kind = "module"
                elif module is None and alias.name.split(".")[0] == "numpy":
                    kind = "numpy"
                if kind:
                    weak[local] = kind
                else:
                    rebound.add(local)
        elif isinstance(node, ast.arg):
            rebound.add(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            rebound.add(node.name)
    generators = set()  # Name nodes in rng = random.Random()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and _is_generator(node.value, weak):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    generators.add(target)
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node not in generators:
            rebound.add(node.id)
    weak.update({target.id: "module" for target in generators})
    return {name: kind for name, kind in weak.items() if name not in rebound}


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
        return f"random.{func.id}()" if weak.get(func.id) == "function" else ""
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


def _is_harmless(node: ast.AST) -> bool:
    """Places where a random value cannot become the secret: comparisons, sleeps, secrets.*(length)."""
    if isinstance(node, ast.Compare):
        return True
    func = getattr(node, "func", None)
    called = getattr(func, "attr", getattr(func, "id", ""))
    owner = getattr(getattr(func, "value", None), "id", "")
    return called in {"sleep", "urandom", "token_hex", "token_bytes", "token_urlsafe"} or owner == "secrets"


@rule("KS002")
def ks002_insecure_randomness(name: str, language: str, text: str) -> Iterator[Finding]:
    """random or numpy.random used to make a token, code, key, salt or password (Python)."""
    if language != "python":
        return
    tree = parse_python(text)
    weak = _weak_sources(tree)
    if not weak:
        return
    lines, _ = line_index(text)
    seen = set()
    stack = [(tree, [], "")]  # (node, names its value is stored under, enclosing function)
    while stack:
        node, targets, function = stack.pop()
        if _is_harmless(node):
            continue
        if isinstance(node, ast.Call):
            call = _weak_call(node, weak)
            if call and node.lineno not in seen and in_secret_context(targets, function):
                seen.add(node.lineno)
                yield Finding("KS002", "high", name, node.lineno,
                              KS002_MESSAGE.format(call=call), snippet_at(lines, node.lineno))
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                stack.append((value, _stored_as([key]) or targets, function))
            continue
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
        stack.extend((child, targets, function) for child in ast.iter_child_nodes(node))
