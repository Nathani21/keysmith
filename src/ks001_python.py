"""KS001 for Python: fast hashes (MD5, SHA-1, SHA-2, SHA-3, BLAKE2) applied to passwords."""

import ast
from collections import ChainMap
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from python_tree import parse_python
from python_helpers import node_mentions_password

KS001_MESSAGE = "fast hash ({algo}) applied to a password; use Argon2id, scrypt or bcrypt"

FAST_HASHES = frozenset(
    {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_224", "sha3_256",
     "sha3_384", "sha3_512", "blake2b", "blake2s"}
)

# hashlib.new and its aliases take the algorithm as an argument.
HASHLIB_NEW = "new"

# Prefix for a name bound to a hash object: "object:md5".
OBJECT = "object:"

# Event kinds, in the order they apply at one position.
CALL, BIND, LOOP_START, LOOP_END = range(4)

SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _definition_parts(node: ast.AST) -> list:
    """What a def, lambda or class evaluates outside its own scope: decorators, defaults, bases."""
    args = getattr(node, "args", None)
    parts = args.defaults + [d for d in args.kw_defaults if d] if args else node.bases + node.keywords
    return parts + getattr(node, "decorator_list", [])


def _scope_nodes(scope: ast.AST) -> Iterator[tuple]:
    """(node, hidden names) for this scope, not for functions or classes inside it.

    Comprehension variables hide outer names, except in its first iterable.
    """
    body = scope.body if isinstance(scope.body, list) else [scope.body]
    stack = [(child, {}) for child in body]
    while stack:
        node, hidden = stack.pop()
        yield node, hidden
        if isinstance(node, COMPREHENSIONS):
            first = node.generators[0].iter
            inner = {**hidden, **dict.fromkeys(_target_names([g.target for g in node.generators]))}
            stack.append((first, hidden))
            for child in ast.iter_child_nodes(node):
                parts = ast.iter_child_nodes(child) if isinstance(child, ast.comprehension) else [child]
                stack.extend((part, inner) for part in parts if part is not first)
        else:
            parts = _definition_parts(node) if isinstance(node, SCOPES) else ast.iter_child_nodes(node)
            stack.extend((child, hidden) for child in parts)


def _import_bindings(node: ast.AST) -> dict:
    """Names an import statement binds: 'module', a hash name, HASHLIB_NEW or None."""
    bound = {}
    for alias in node.names if isinstance(node, (ast.Import, ast.ImportFrom)) else []:
        what = None
        if isinstance(node, ast.Import):
            what = "module" if alias.name == "hashlib" else None
        elif node.module == "hashlib" and alias.name in FAST_HASHES | {HASHLIB_NEW}:
            what = alias.name
        bound[alias.asname or alias.name.split(".")[0]] = what
    return bound


def _new_algorithm(call: ast.Call) -> tuple:
    """(algorithm, data arguments) for hashlib.new(name, data) in any argument form."""
    name_node, data = call.args[0] if call.args else None, call.args[1:]
    for keyword in call.keywords:
        if keyword.arg == "name":
            name_node = keyword.value
        elif keyword.arg in ("data", "string"):
            data.append(keyword.value)
    if isinstance(name_node, ast.Constant) and isinstance(name_node.value, str):
        algo = name_node.value.lower()
        # 'SHA-256' -> sha256, 'sha3-256' -> sha3_256
        algo = algo.replace("-", "_") if algo.startswith("sha3") else algo.replace("-", "")
        if algo in FAST_HASHES:
            return algo, data
    return None, []


def _python_hash_call(call: ast.Call, env: dict) -> tuple:
    """(algorithm, data args) if this call makes a fast hash; env maps names to 'module', a hash or 'new'."""
    func = call.func
    data = list(call.args) + [k.value for k in call.keywords if k.arg in ("data", "string")]
    if isinstance(func, ast.Name):
        bound = env.get(func.id)
        if bound == HASHLIB_NEW:
            return _new_algorithm(call)
        if bound in FAST_HASHES:
            return bound, data
    if isinstance(func, ast.Attribute):
        owner = func.value
        if isinstance(owner, ast.Name) and env.get(owner.id) == "module":
            if func.attr in FAST_HASHES:
                return func.attr, data
            if func.attr == HASHLIB_NEW:
                return _new_algorithm(call)
        if func.attr == "new":
            owner_name = owner.id if isinstance(owner, ast.Name) else getattr(owner, "attr", "")
            # pycryptodome modules: Crypto.Hash.SHA256.new(data), BLAKE2b.new(data=...)
            if owner_name[:1].isupper() and owner_name.lower() in FAST_HASHES:
                return owner_name.lower(), data
    return None, []


def _assigned_names(node: ast.AST) -> list:
    """Plain names (re)bound or deleted by a statement other than an import or loop."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler)):
        return [node.name] if node.name else []
    targets = []
    if isinstance(node, (ast.Assign, ast.Delete)):
        targets = node.targets
    elif isinstance(node, ast.withitem):
        targets = [node.optional_vars]
    elif isinstance(node, (ast.AugAssign, ast.NamedExpr)) or (
        isinstance(node, ast.AnnAssign) and node.value is not None  # "h: T" binds nothing
    ):
        targets = [node.target]
    return _target_names(targets)


def _target_names(targets: list) -> list:
    """Names bound by assignment targets: x, (x, y), [x, *y]; not a[i] or obj.attr."""
    names, stack = [], list(targets)
    while stack:
        target = stack.pop()
        if isinstance(target, ast.Name):
            names.append(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            stack.extend(target.elts)
        elif isinstance(target, ast.Starred):
            stack.append(target.value)
    return names


def _end(node: ast.AST) -> tuple:
    return node.end_lineno, node.end_col_offset


def _python_ks001_scope(scope: ast.AST, inherited: dict, name: str, lines: list) -> Iterator[Finding]:
    """Check one scope in source order; a hash binding ends when the name is reassigned.

    env maps a name to 'module', a hash name, HASHLIB_NEW, or OBJECT + a hash
    name for a hash object such as h = hashlib.md5().
    """
    env = dict(inherited)
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        params = scope.args
        for arg in params.posonlyargs + params.args + params.kwonlyargs + [params.vararg, params.kwarg]:
            if arg is not None:
                env.pop(arg.arg, None)
    events = []  # (position, kind, tie-break, node, hidden names)
    for node, hidden in _scope_nodes(scope):
        if isinstance(node, ast.Call):
            events.append(((node.lineno, node.col_offset), CALL, (), node, hidden))
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            events.append((_end(node.iter), LOOP_START, (), node, hidden))
            inner_first = (-node.lineno, -node.col_offset)
            events.append((_end(node.body[-1]), LOOP_END, inner_first, node, hidden))
        elif isinstance(node, (ast.Import, ast.ImportFrom)) or _assigned_names(node):
            place = getattr(node, "optional_vars", None) or getattr(node, "type", None) or node
            events.append((_end(place), BIND, (), node, hidden))
    # What each open loop's variables were before it. The loop may run zero times,
    # so they come back after the body, unless the body itself rebinds the name.
    loops = []
    for _, kind, _, node, hidden in sorted(events, key=lambda e: e[:3]):
        if kind == LOOP_START:
            targets = set(_target_names([node.target]))
            loops.append({t: env.pop(t) for t in targets if t in env})
            continue
        if kind == LOOP_END:
            env.update(loops.pop())
            continue
        visible = ChainMap(hidden, env)  # hidden names read as None, without copying env
        if kind == BIND:
            bindings = _import_bindings(node)
            if not bindings:
                value, algo = getattr(node, "value", None), None
                if isinstance(value, ast.Call) and not isinstance(node, ast.AugAssign):
                    algo, _ = _python_hash_call(value, visible)
                bindings = dict.fromkeys(_assigned_names(node), OBJECT + algo if algo else None)
            for local, bound in bindings.items():
                for before in loops:
                    before.pop(local, None)
                env.pop(local, None)
                if bound:
                    env[local] = bound
            continue
        algo, data = _python_hash_call(node, visible)
        func = node.func
        if algo is None and isinstance(func, ast.Attribute) and func.attr == "update":
            bound = visible.get(func.value.id) if isinstance(func.value, ast.Name) else None
            if bound and bound.startswith(OBJECT):
                algo, data = bound[len(OBJECT):], list(node.args)
        if algo and any(node_mentions_password(arg) for arg in data):
            yield Finding("KS001", "high", name, node.lineno,
                          KS001_MESSAGE.format(algo=algo), snippet_at(lines, node.lineno))


def _python_ks001(name: str, text: str) -> Iterator[Finding]:
    tree = parse_python(text)
    lines, _ = line_index(text)
    module_env = {}
    for node in tree.body:
        module_env.update(_import_bindings(node) or dict.fromkeys(_assigned_names(node)))
    module_env = {local: bound for local, bound in module_env.items() if bound}
    yield from _python_ks001_scope(tree, {}, name, lines)
    for node in ast.walk(tree):
        if isinstance(node, SCOPES):
            yield from _python_ks001_scope(node, module_env, name, lines)


@rule("KS001")
def ks001_weak_password_hashing(name: str, language: str, text: str) -> Iterator[Finding]:
    """MD5, SHA-1, SHA-2, SHA-3 or BLAKE2 applied directly to a password (Python)."""
    if language == "python":
        yield from _python_ks001(name, text)
