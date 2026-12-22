"""KS001 for Python: fast hashes (MD5, SHA-1, SHA-2, SHA-3, BLAKE2) applied to passwords."""

import ast
from typing import Iterator

from core import Finding, line_index, parse_python, rule, snippet_at
from names import node_mentions_password

KS001_MESSAGE = "fast hash ({algo}) applied to a password; use Argon2id, scrypt or bcrypt"

FAST_HASHES = frozenset(
    {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_224", "sha3_256",
     "sha3_384", "sha3_512", "blake2b", "blake2s"}
)

# pycryptodome modules: Crypto.Hash.SHA256.new(data)
PYCRYPTO_HASHES = frozenset({"MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512",
                             "SHA3_256", "SHA3_512", "BLAKE2b", "BLAKE2s"})

# hashlib.new and its aliases take the algorithm as an argument.
HASHLIB_NEW = "new"

SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def _scope_nodes(scope: ast.AST) -> Iterator[ast.AST]:
    """Nodes that belong to this scope, not to functions or classes inside it."""
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, SCOPES):
            stack.extend(ast.iter_child_nodes(node))


def _import_bindings(node: ast.AST) -> dict:
    """Names an import statement binds: 'module', a hash name, HASHLIB_NEW or None."""
    bound = {}
    if isinstance(node, ast.Import):
        for alias in node.names:
            local = alias.asname or alias.name.split(".")[0]
            bound[local] = "module" if alias.name == "hashlib" else None
    elif isinstance(node, ast.ImportFrom):
        for alias in node.names:
            local = alias.asname or alias.name
            if node.module != "hashlib":
                bound[local] = None
            elif alias.name in FAST_HASHES or alias.name == HASHLIB_NEW:
                bound[local] = alias.name
            else:
                bound[local] = None
    return bound


def _new_algorithm(call: ast.Call) -> tuple:
    """(algorithm, data arguments) for hashlib.new(name, data) in any argument form."""
    name_node, data = None, list(call.args[1:])
    if call.args:
        name_node = call.args[0]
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
            if owner_name in PYCRYPTO_HASHES:
                return owner_name.lower(), data
    return None, []


def _assigned_names(node: ast.AST) -> list:
    """Plain names (re)bound by an assignment, augmented assignment or with statement."""
    targets = []
    if isinstance(node, ast.Assign):
        targets = node.targets
    elif isinstance(node, ast.AnnAssign):
        targets = [node.target] if node.value is not None else []  # "h: T" binds nothing
    elif isinstance(node, ast.AugAssign):
        targets = [node.target]
    elif isinstance(node, ast.withitem) and node.optional_vars is not None:
        targets = [node.optional_vars]
    elif isinstance(node, ast.NamedExpr):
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


def _python_ks001_scope(scope: ast.AST, inherited: dict, name: str, lines: list) -> Iterator[Finding]:
    """Check one scope in source order; a hash binding ends when the name is reassigned."""
    env = dict(inherited)
    hash_vars = {}
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        params = scope.args
        for arg in params.posonlyargs + params.args + params.kwonlyargs + [params.vararg, params.kwarg]:
            if arg is not None:
                env.pop(arg.arg, None)
    events, saved = [], {}
    for node in _scope_nodes(scope):
        if isinstance(node, ast.Call):
            events.append(((node.lineno, node.col_offset), 0, node))
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            # The target is bound after the iterable is evaluated, then rebound
            # each pass; after the loop it may still hold its old value (zero passes).
            events.append(((node.iter.end_lineno, node.iter.end_col_offset), 2, node))
            events.append(((node.end_lineno, node.end_col_offset), 3, node))
        elif isinstance(node, (ast.Import, ast.ImportFrom)) or _assigned_names(node):
            end = (getattr(node, "end_lineno", 0) or 0, getattr(node, "end_col_offset", 0) or 0)
            events.append((end, 1, node))
    for _, kind, node in sorted(events, key=lambda e: (e[0], e[1])):
        if kind == 2:  # loop starts: inside the body the target is the loop variable
            saved[id(node)] = {}
            for local in _target_names([node.target]):
                saved[id(node)][local] = (env.pop(local, None), hash_vars.pop(local, None))
            continue
        if kind == 3:  # loop ends: a loop that never ran left the old binding in place
            for local, (old_env, old_hash) in saved.pop(id(node), {}).items():
                if old_env is not None and local not in env:
                    env[local] = old_env
                if old_hash is not None and local not in hash_vars:
                    hash_vars[local] = old_hash
            continue
        if kind == 1:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for local, bound in _import_bindings(node).items():
                    hash_vars.pop(local, None)
                    if bound is None:
                        env.pop(local, None)
                    else:
                        env[local] = bound
                continue
            value = getattr(node, "value", None)
            algo = None
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and isinstance(value, ast.Call):
                algo, _ = _python_hash_call(value, env)
            for local in _assigned_names(node):
                env.pop(local, None)
                hash_vars.pop(local, None)
                if algo:
                    hash_vars[local] = algo
            continue
        algo, data = _python_hash_call(node, env)
        func = node.func
        if algo is None and isinstance(func, ast.Attribute) and func.attr == "update":
            if isinstance(func.value, ast.Name) and func.value.id in hash_vars:
                algo, data = hash_vars[func.value.id], list(node.args)
        if algo and any(node_mentions_password(arg) for arg in data):
            yield Finding("KS001", "high", name, node.lineno,
                          KS001_MESSAGE.format(algo=algo), snippet_at(lines, node.lineno))


def _python_ks001(name: str, text: str) -> Iterator[Finding]:
    tree = parse_python(text)
    lines, _ = line_index(text)
    module_env = {}
    for node in tree.body:
        for local, bound in _import_bindings(node).items():
            if bound is None:
                module_env.pop(local, None)
            else:
                module_env[local] = bound
    yield from _python_ks001_scope(tree, {}, name, lines)
    for node in ast.walk(tree):
        if isinstance(node, SCOPES):
            yield from _python_ks001_scope(node, module_env, name, lines)


@rule("KS001")
def ks001_weak_password_hashing(name: str, language: str, text: str) -> Iterator[Finding]:
    """MD5, SHA-1, SHA-2, SHA-3 or BLAKE2 applied directly to a password (Python)."""
    if language == "python":
        yield from _python_ks001(name, text)
