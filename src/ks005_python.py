"""KS005 for Python: keys, passwords and tokens written in the code."""

import ast
import re
from typing import Iterator

from core import Finding, line_index, rule
from python_imports import full_name, imported_names
from python_tree import parse_python
from secret_lines import IN_CODE, secret_findings
from secret_text import is_real_default, is_secret_value, names_a_secret
from skipped_paths import TEST_FILE

STORED = "a password, key or token" + IN_CODE
USED = "the key given to this function" + IN_CODE
DEFAULT = "without this setting, the app runs with a secret written in the code; stop with an error instead"

# (function, position of its key, keyword of its key)
KEY_ARGUMENTS = (
    (r"(jose\.)?jwt\.(en|de)code|jose\.jws\.(sign|verify)", 1, "key"),
    (
        r"hmac\.(new|digest)|Crypto(dome)?\.(Cipher\.\w+|Hash\.HMAC)\.new|cryptography\.fernet\.Fernet"
        r"|cryptography\.hazmat\.primitives\.(ciphers\.(aead|algorithms)\.\w+|hmac\.HMAC)",
        0, "key",
    ),
    (r"itsdangerous\.(\w+\.)?\w*(Serializer|Signer)", 0, "secret_key"),
)
# HMAC keys that a protocol makes public.
PROTOCOL_LABELS = re.compile(r"WebAppData|Bitcoin seed|ed25519 seed|mnemonic|.*PUBLIC KEY.*", re.S)
READS_SETTING = re.compile(r"os\.getenv|os\.environ\.get|decouple\.config")
# "...".encode(), bytes.fromhex("..."), sha256(b"...").digest(): still the same value
CONVERSIONS = frozenset(
    "encode fromhex unhexlify b64decode urlsafe_b64decode b64encode urlsafe_b64encode "
    "bytes bytearray sha256 md5 digest hexdigest ljust".split()
)


def _text(node: ast.AST) -> str:
    """The text of a str or bytes literal, or ""."""
    value = getattr(node, "value", None) if isinstance(node, ast.Constant) else None
    if isinstance(value, bytes):
        return value.decode("latin-1")
    return value if isinstance(value, str) else ""


def _name(node: ast.AST) -> str:
    """password for password, self.password and config["password"]."""
    if isinstance(node, ast.Subscript):
        return _text(node.slice)
    return getattr(node, "id", None) or getattr(node, "attr", None) or ""


def _literal(node: ast.AST, constants: dict) -> ast.AST:
    """The literal behind a value, through conversions and names with one value; or None."""
    for _ in range(10):
        if _text(node):
            return node
        if isinstance(node, (ast.Name, ast.Attribute)):
            node = constants.get(ast.unparse(node))
        elif isinstance(node, ast.Call):
            called = _name(node.func)
            if called not in CONVERSIONS:
                return None
            owner = getattr(node.func, "value", None)
            node = owner if called in ("encode", "digest", "hexdigest", "ljust") else (node.args or [None])[0]
        else:
            return None
    return None


def _named_values(node: ast.AST) -> list:
    """(name, value) for each value stored, passed or compared under a name."""
    if isinstance(node, ast.Assign):
        return [(_name(target), node.value) for target in node.targets]
    if isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
        return [(_name(node.target), node.value)]
    if isinstance(node, ast.Call):
        return [(keyword.arg or "", keyword.value) for keyword in node.keywords]
    if isinstance(node, ast.Dict):
        return [(_text(key), value) for key, value in zip(node.keys, node.values)]
    if isinstance(node, ast.arguments):
        names = [arg.arg for arg in [*node.posonlyargs, *node.args]]
        defaults = list(zip(names[len(names) - len(node.defaults) :], node.defaults))
        return defaults + [(arg.arg, value) for arg, value in zip(node.kwonlyargs, node.kw_defaults)]
    if isinstance(node, ast.Compare) and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
        return [(_name(node.left), node.comparators[0])]
    return []


def _constants(nodes: list) -> dict:
    """KEY, settings.key or Config.KEY -> the only value it is given. Parameters and changed names are left out."""
    values, owners = {}, {}
    for node in nodes:
        if isinstance(node, ast.ClassDef):
            owners.update((id(child), node.name) for child in node.body)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            for target in getattr(node, "targets", None) or [node.target]:
                name, owner = ast.unparse(target), owners.get(id(node))
                for path in [f"{prefix}.{name}" for prefix in (owner, "self", "cls")] if owner else [name]:
                    values[path] = None if path in values else node.value
        elif isinstance(node, ast.arg):
            values[node.arg] = None
        elif isinstance(node, (ast.AugAssign, ast.For)):
            values[ast.unparse(node.target)] = None
    return values


def _argument(call: ast.Call, position: int, keyword: str) -> ast.AST:
    given = [k.value for k in call.keywords if k.arg == keyword]
    return (given or call.args[position : position + 1] or [None])[0]


def _setting_default(node: ast.AST, names: dict) -> tuple:
    """(setting, default) of os.getenv("X", default) or os.getenv("X") or default; else ("", None)."""
    call, default = node, None
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        call, default = node.values[0], node.values[-1]
    if not isinstance(call, ast.Call) or not call.args or not READS_SETTING.fullmatch(full_name(call.func, names)):
        return "", None
    if call is node:
        default = _argument(call, 1, "default")
    return _text(call.args[0]), default


@rule("KS005")
def ks005_hardcoded_secret(name: str, language: str, text: str) -> Iterator[Finding]:
    """A key, password or token written in the code (Python)."""
    if language != "python" or TEST_FILE.search(name):
        return
    lines = line_index(text)[0]
    found = []  # (line, severity, message, secret)
    tree = parse_python(text)
    nodes = list(ast.walk(tree))
    names, constants = imported_names(tree), _constants(nodes)

    def add(severity, message, literal):
        found.append((literal.lineno, severity, message, _text(literal)))

    for node in nodes:
        setting, default = _setting_default(node, names)
        if names_a_secret(setting) and is_real_default(_text(_literal(default, constants))):
            add("medium", DEFAULT, _literal(default, constants))
        for stored, value in _named_values(node):
            if names_a_secret(stored) and is_secret_value(stored, _text(_literal(value, {}))):
                add("high", STORED, _literal(value, {}))
        if isinstance(node, ast.Call):
            called = full_name(node.func, names)
            for function, position, keyword in KEY_ARGUMENTS:
                if re.fullmatch(function, called):
                    key = _literal(_argument(node, position, keyword), constants)
                    if key is not None and not PROTOCOL_LABELS.fullmatch(_text(key)):
                        add("high", USED, key)
    yield from secret_findings(name, lines, found)
