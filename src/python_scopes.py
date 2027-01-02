"""Which function or class a Python name belongs to."""

import ast


class Scopes:
    """Every node with the number of its scope (0 is the module), and where names get their values."""

    def __init__(self, tree: ast.AST) -> None:
        self.nodes, self.parents, self.classes, self.shared = [], [None], set(), set()
        self.given, self.dictionaries = {}, {}  # (scope, name) -> how often it is given a value; its dictionary
        stack = [(tree, 0)]
        while stack:
            node, scope = stack.pop()
            self.nodes.append((node, scope))
            self._bind(node, scope)
            children, inside = list(ast.iter_child_nodes(node)), set()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                if isinstance(node, ast.ClassDef):
                    self.classes.add(len(self.parents))
                else:
                    children += ast.iter_child_nodes(node.args)  # defaults are read outside the function
                    children.remove(node.args)
                self.parents.append(scope)
                inside = set(map(id, node.body if isinstance(node.body, list) else [node.body]))
            inner = len(self.parents) - 1
            for child in children:
                is_inside = id(child) in inside or isinstance(child, ast.arg)
                stack.append((child, inner if is_inside else scope))

    def _bind(self, node: ast.AST, scope: int) -> None:
        names = []
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            names = [node.id]
        elif isinstance(node, ast.arg):
            names = [node.arg]
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            self.shared.update(node.names)
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict):
            self.dictionaries.update({(scope, getattr(target, "id", "")): node.value for target in node.targets})
        else:  # functions, classes, "import a as b", "except E as e", and the names that match captures
            name = getattr(node, "asname", 0) or getattr(node, "name", 0) or getattr(node, "rest", 0)
            names = [name.split(".")[0]] if isinstance(name, str) else []
        for name in names:
            self.given[scope, name] = self.given.get((scope, name), 0) + 1

    def home(self, name: str, scope: int) -> int:
        """The scope whose variable this name is. A class body's names are seen only in that body.

        A name that is global or nonlocal anywhere counts as one variable of the whole file.
        """
        if name in self.shared:
            return 0
        start = scope
        while scope is not None and ((scope, name) not in self.given or scope in self.classes and scope != start):
            scope = self.parents[scope]
        return scope or 0

    def dictionary(self, node: ast.AST, scope: int) -> ast.AST:
        """The dictionary behind a name that is given only that value; otherwise the node itself."""
        if not isinstance(node, ast.Name) or node.id in self.shared:
            return node
        place = self.home(node.id, scope), node.id
        return self.dictionaries.get(place, node) if self.given.get(place) == 1 else node
