"""KS008 for Python: TLS certificate checks turned off, or never turned on."""

import ast
import re
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from python_imports import full_name, imported_names
from python_tree import parse_python
from python_values import constants_in, follow
from skipped_paths import TEST_FILE

NO_CHECK = "the server's certificate is not checked, so anyone on the network path can read and change this traffic; "
KEEP_ON = NO_CHECK + "keep the check on, and trust a private CA through a CA file"
NO_HOST = "the certificate is not checked against the server's name, so one for any other site is accepted; keep it on"
NO_CONTEXT = NO_CHECK + "this function checks only when it gets context=ssl.create_default_context()"
OLD_TLS = "SSL 3, TLS 1.0 and TLS 1.1 are broken or withdrawn; use TLS 1.2 or later"

RANK = ("high", "medium", "low", "")
HTTP_CALL = re.compile(r"get|post|put|patch|delete|head|options|request|send|stream|ws_connect|(?:Async)?Client|Session")
HTTP_LIBRARY = re.compile(r"(?:requests|httpx|boto3|botocore|urllib3|hvac)\..+")
# setting=False turns the check off, whatever library it belongs to
OFF_WHEN_FALSE = frozenset("verify_ssl ssl_verify verify_certs validate_certs ssl_verify_cert verify_ssl_certs".split())
OFF_WHEN_TRUE = frozenset("tlsAllowInvalidCertificates tlsAllowInvalidHostnames tlsInsecure".split())
# These check nothing unless they are given a context. The number is its position before Python 3.12.
MAIL_AND_FTP = {"smtplib.SMTP_SSL": 7, "imaplib.IMAP4_SSL": 4, "poplib.POP3_SSL": 5, "ftplib.FTP_TLS": 6}
MAIL_LIBRARY = re.compile(r"(?:smtplib|imaplib|poplib)\b")
UNVERIFIED = re.compile(r"ssl\._create_(?:unverified|stdlib)_context")
OLD_VERSION = re.compile(r"ssl\.(?:PROTOCOL_|TLSVersion\.)(?:SSLv[23]|TLSv1|TLSv1_1)")
THIS_COMPUTER = re.compile(
    r"(?:https?://)?(?:[^/?#@]*@)?(?:localhost|127\.\d+\.\d+\.\d+|\[::1\])(?::\d+)?(?:[/?#]|\Z)", re.I
)


def _is_cert_none(node: ast.AST) -> bool:
    """ssl.CERT_NONE, or CERT_NONE imported on its own."""
    return "CERT_NONE" in (getattr(node, "attr", ""), getattr(node, "id", ""))


def _keyword_problem(call: ast.Call, called: str, keyword: str, value: ast.AST, constants: dict) -> str:
    """Why this keyword=value is a problem, or ""."""
    constant = getattr(value, "value", "?") if isinstance(value, ast.Constant) else "?"
    last = called.rpartition(".")[2] or getattr(call.func, "attr", "")
    if constant is False:
        http = HTTP_CALL.fullmatch(last) or HTTP_LIBRARY.fullmatch(called)
        if keyword in OFF_WHEN_FALSE or keyword == "verify" and http:
            return KEEP_ON
        if keyword == "ssl" and (called == "aiohttp.TCPConnector" or last in ("get", "post", "request", "ws_connect")):
            return KEEP_ON
        if keyword in ("assert_hostname", "ssl_check_hostname"):
            return NO_HOST
    if constant is True and keyword in OFF_WHEN_TRUE:
        return KEEP_ON
    if keyword not in ("cert_reqs", "ssl_cert_reqs"):
        return ""
    # a server that asks visitors for no certificate is normal; uvicorn's helper passes on its own setting
    settings = {item.arg: item.value for item in call.keywords}
    side = follow(settings.get("server_side"), constants)
    helper = "create_ssl_context" in (last, getattr(call.func, "id", "")) and "certfile" in settings
    server = called.startswith(("uvicorn.", "hypercorn.")) or (
        isinstance(side, ast.Constant) and bool(side.value)
        or helper and getattr(settings.get("cert_reqs"), "attr", "") == "ssl_cert_reqs"
    )
    if not server:
        # redis: ssl_cert_reqs=None turns the check off; urllib3: cert_reqs=None means the default
        if str(constant).upper() == "CERT_NONE" or _is_cert_none(value) or (
            keyword == "ssl_cert_reqs" and str(constant).lower() == "none"
        ):
            return KEEP_ON
    return ""


def _is_local(call: ast.Call, called: str, options: dict, constants: dict) -> bool:
    """Is the address given to this call this computer?"""
    method = getattr(call.func, "attr", "") or called.rpartition(".")[2]
    position = 1 if method in ("request", "stream") else 0  # after the HTTP method
    given = options.get("url") or options.get("base_url") or options.get("host") or call.args[position : position + 1]
    address = follow(given[0] if isinstance(given, list) and given else given or None, constants)
    return isinstance(address, ast.Constant) and bool(THIS_COMPUTER.match(str(address.value)))


def _is_unsafe_mail(call: ast.Call, called: str, options: dict, names: dict, constants: dict) -> bool:
    """A mail or FTP connection from the standard library without a context."""
    if any(isinstance(arg, ast.Starred) for arg in call.args):
        return False
    context = options.get("context") or options.get("ssl_context")
    if called in MAIL_AND_FTP:
        context = context or (call.args[MAIL_AND_FTP[called] :] or [None])[0]
    elif getattr(call.func, "attr", "") in ("starttls", "stls") and not call.args:
        made = follow(call.func.value, constants)
        library = [full_name(made.func, names)] if isinstance(made, ast.Call) else names.values()
        if not any(MAIL_LIBRARY.match(path) for path in library):
            return False
    else:
        return False
    if context is None:
        return True
    context = follow(context, constants)
    return isinstance(context, ast.Constant) and context.value is None


def _call_problem(call: ast.Call, names: dict, constants: dict, awaited: bool) -> tuple:
    """(severity, message) for one call, or None."""
    called = full_name(call.func, names)
    options = {keyword.arg: keyword.value for keyword in call.keywords}
    for keyword, value in options.items():
        known = follow(value, constants, "CERT_NONE")
        problem = keyword and _keyword_problem(call, called, keyword, known, constants)
        if problem:
            return "low" if _is_local(call, called, options, constants) else "high", problem
    if None in options:  # **options: the context could be in there
        return None
    # the standard library has nothing to await: that is another library, such as aiosmtplib
    if not awaited and _is_unsafe_mail(call, called, options, names, constants):
        return "low" if _is_local(call, called, options, constants) else "medium", NO_CONTEXT
    given = [full_name(arg, names) for arg in [*call.args, *options.values()]]
    if "OpenSSL.SSL.VERIFY_NONE" in given:
        return "high", KEEP_ON
    if any(OLD_VERSION.fullmatch(path) for path in given):
        return "medium", OLD_TLS
    return None


def _assignment_problem(target: ast.AST, value: ast.AST, names: dict, constants: dict) -> tuple:
    """(severity, message) for session.verify = False and the like, or None."""
    setting = getattr(target, "attr", "")
    context = follow(getattr(target, "value", None), constants)
    if setting != "minimum_version" and isinstance(context, ast.Call) and any(
        getattr(arg, "attr", "") in ("PROTOCOL_TLS_SERVER", "CLIENT_AUTH")
        for arg in [*context.args, *(keyword.value for keyword in context.keywords)]
    ):
        return None  # a server that asks visitors for no certificate is normal
    known = follow(value, constants)
    off = isinstance(known, ast.Constant) and known.value is False
    if setting == "verify" and off:
        return "high", KEEP_ON
    if setting == "check_hostname" and off:
        return "high", NO_HOST
    if setting == "verify_mode" and _is_cert_none(follow(value, constants, "CERT_NONE")):
        return "high", KEEP_ON
    if setting == "minimum_version" and OLD_VERSION.fullmatch(full_name(value, names)):
        return "medium", OLD_TLS
    if isinstance(target, ast.Subscript) and getattr(target.slice, "value", "") == "PYTHONHTTPSVERIFY":
        return ("high", KEEP_ON) if getattr(known, "value", "") == "0" else None
    return None


@rule("KS008")
def ks008_tls_off(name: str, language: str, text: str) -> Iterator[Finding]:
    """A TLS connection that does not check the server's certificate (Python)."""
    if language != "python" or TEST_FILE.search(name):
        return
    if not re.search(r"verif|ssl|tls|cert_reqs|stls|hostname|HTTPSVERIFY", text, re.I):
        return
    tree = parse_python(text)
    names, constants = imported_names(tree), constants_in(tree)
    found, unchecked = {}, set()  # line -> (severity, message, (block, context))
    blocks, awaited = {}, set()  # id of a statement -> the list of statements it is in; ids of awaited calls
    for node in ast.walk(tree):
        for field in ("body", "orelse", "finalbody"):
            statements = getattr(node, field, None)
            if isinstance(statements, list):
                blocks.update((id(statement), (id(node), field)) for statement in statements)
        if isinstance(node, ast.Await):
            awaited.add(id(node.value))
        problem, owner = None, ""
        if isinstance(node, ast.Call):
            problem = _call_problem(node, names, constants, id(node) in awaited)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value:
            for target in getattr(node, "targets", None) or [node.target]:
                problem = problem or _assignment_problem(target, node.value, names, constants)
                if problem and isinstance(target, ast.Attribute):
                    owner = blocks.get(id(node)), ast.unparse(target.value)
                    if target.attr == "verify_mode":
                        unchecked.add(owner)
        elif isinstance(node, (ast.Attribute, ast.Name)) and isinstance(node.ctx, ast.Load):
            if UNVERIFIED.fullmatch(full_name(node, names)):
                problem = "high", KEEP_ON
        if problem and RANK.index(problem[0]) < RANK.index(found.get(node.lineno, ("",))[0]):
            found[node.lineno] = (*problem, owner)
    lines, _ = line_index(text)
    for line, (severity, message, owner) in sorted(found.items()):
        if message == NO_HOST and owner in unchecked:
            continue  # the whole check is off, which is reported on its own line
        yield Finding("KS008", severity, name, line, message, snippet_at(lines, line))
