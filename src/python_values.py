"""Find the value behind a Python name, when the file gives it only one."""

import ast


def constants_in(tree: ast.Module) -> dict:
    """KEY or Config.KEY -> its only value in the file. A parameter counts with its default.

    It also holds id(node) -> "Config.KEY" for each self.KEY and cls.KEY inside class Config.
    """
    values, owners, known = {}, {}, set()

    def give(name, value):
        values[name] = None if name in values else value

    def give_target(target, value):
        known.add(id(target))
        path, owner = ast.unparse(target), owners.get(id(target))
        give(f"{owner}.{path}" if owner else values.get(id(target)) or path, value)

    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):  # names in a class body belong to the class
            for inner in ast.walk(node):
                if isinstance(inner, ast.Attribute) and getattr(inner.value, "id", "") in ("self", "cls"):
                    values[id(inner)] = f"{node.name}.{inner.attr}"
            for statement in node.body:
                if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                    for target in getattr(statement, "targets", None) or [statement.target]:
                        owners[id(target)] = node.name
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            for target in getattr(node, "targets", None) or [node.target]:
                if isinstance(target, (ast.Name, ast.Attribute)):
                    give_target(target, node.value)
        elif isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Store) and id(node) not in known:
            give_target(node, None)  # a loop, "a, b = ...", "a += 1", "with ... as a"
        elif isinstance(node, ast.arguments):
            names = [arg.arg for arg in [*node.posonlyargs, *node.args]]
            defaults = [None] * (len(names) - len(node.defaults)) + node.defaults
            for name, default in zip(names + [arg.arg for arg in node.kwonlyargs], defaults + node.kw_defaults):
                give(name, default)
    return values


def follow(node: ast.AST, constants: dict, stop_at: str = "") -> ast.AST:
    """The value behind a name or attribute; None if it is not known. stop_at is a last name to keep as it is."""
    for _ in range(5):
        if not isinstance(node, (ast.Name, ast.Attribute)) or stop_at in (getattr(node, "id", 0), getattr(node, "attr", 0)):
            return node
        node = constants.get(constants.get(id(node)) or ast.unparse(node))
    return None
