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

HTTP_CALL = re.compile(r"get|post|put|patch|delete|head|options|request|send|stream|ws_connect|(?:Async)?Client|Session")
HTTP_LIBRARY = re.compile(r"(?:requests|httpx|boto3|botocore|urllib3|hvac)\..+")
# setting=False turns the check off, whatever library it belongs to
OFF_WHEN_FALSE = frozenset("verify_ssl ssl_verify verify_certs validate_certs ssl_verify_cert verify_ssl_certs".split())
OFF_WHEN_TRUE = frozenset("tlsAllowInvalidCertificates tlsAllowInvalidHostnames tlsInsecure".split())
# These check nothing unless they are given a context.
MAIL_AND_FTP = re.compile(r"smtplib\.SMTP_SSL|imaplib\.IMAP4_SSL|poplib\.POP3_SSL|ftplib\.FTP_TLS")
MAIL_LIBRARY = re.compile(r"(?:smtplib|imaplib|poplib)\b")
UNVERIFIED = re.compile(r"ssl\._create_(?:unverified|stdlib)_context")
OLD_VERSION = re.compile(r"ssl\.(?:PROTOCOL_|TLSVersion\.)(?:SSLv[23]|TLSv1|TLSv1_1)")
THIS_COMPUTER = re.compile(r"(?:https?://)?(?:localhost|127\.\d+\.\d+\.\d+|\[::1\])(?:[:/]|\Z)")


def _is_cert_none(node: ast.AST) -> bool:
    """ssl.CERT_NONE, or CERT_NONE imported on its own."""
    return "CERT_NONE" in (getattr(node, "attr", ""), getattr(node, "id", ""))


def _keyword_problem(call: ast.Call, called: str, keyword: str, value: ast.AST) -> str:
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
    if keyword in ("cert_reqs", "ssl_cert_reqs"):
        # redis: ssl_cert_reqs=None turns the check off; urllib3: cert_reqs=None means the default
        if str(constant).upper() == "CERT_NONE" or _is_cert_none(value) or (
            keyword == "ssl_cert_reqs" and str(constant).lower() == "none"
        ):
            return KEEP_ON
    return ""


def _call_problem(call: ast.Call, names: dict, constants: dict) -> tuple:
    """(severity, message) for one call, or None."""
    called = full_name(call.func, names)
    options = {keyword.arg: keyword.value for keyword in call.keywords}
    for keyword, value in options.items():
        known = value if _is_cert_none(value) else follow(value, constants)
        problem = keyword and _keyword_problem(call, called, keyword, known)
        if problem:
            target = call.args[0] if call.args else None
            local = isinstance(target, ast.Constant) and THIS_COMPUTER.match(str(target.value))
            return "low" if local else "high", problem
    if None in options:  # **options: the context could be in there
        return None
    upgrades = getattr(call.func, "attr", "") in ("starttls", "stls") and not call.args
    if MAIL_AND_FTP.fullmatch(called) or upgrades and any(MAIL_LIBRARY.match(path) for path in names.values()):
        context = options.get("context", options.get("ssl_context"))
        if context is None or isinstance(context, ast.Constant) and context.value is None:
            return "medium", NO_CONTEXT
    given = [full_name(arg, names) for arg in [*call.args, *options.values()]]
    if "OpenSSL.SSL.VERIFY_NONE" in given:
        return "high", KEEP_ON
    if any(OLD_VERSION.fullmatch(path) for path in given):
        return "medium", OLD_TLS
    return None


def _assignment_problem(target: ast.AST, value: ast.AST, names: dict, constants: dict) -> tuple:
    """(severity, message) for session.verify = False and the like, or None."""
    known = follow(value, constants)
    off = isinstance(known, ast.Constant) and known.value is False
    setting = getattr(target, "attr", "")
    if setting == "verify" and off:
        return "high", KEEP_ON
    if setting == "check_hostname" and off:
        return "high", NO_HOST
    if setting == "verify_mode" and _is_cert_none(value):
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
    found, unchecked = {}, set()  # line -> (severity, message, context whose host name is not checked)
    for node in ast.walk(tree):
        problem, owner = None, ""
        if isinstance(node, ast.Call):
            problem = _call_problem(node, names, constants)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value:
            for target in getattr(node, "targets", None) or [node.target]:
                problem = problem or _assignment_problem(target, node.value, names, constants)
                if problem and isinstance(target, ast.Attribute):
                    owner = ast.unparse(target.value)
                    if target.attr == "verify_mode":
                        unchecked.add(owner)
        elif isinstance(node, (ast.Attribute, ast.Name)) and isinstance(node.ctx, ast.Load):
            if UNVERIFIED.fullmatch(full_name(node, names)):
                problem = "high", KEEP_ON
        if problem and node.lineno not in found:
            found[node.lineno] = (*problem, owner)
    lines, _ = line_index(text)
    for line, (severity, message, owner) in sorted(found.items()):
        if message == NO_HOST and owner in unchecked:
            continue  # the whole check is off, which is reported on its own line
        yield Finding("KS008", severity, name, line, message, snippet_at(lines, line))
