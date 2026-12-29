"""KS008 for JavaScript and TypeScript: TLS certificate checks turned off."""

import bisect
import re
from typing import Iterator

from core import Finding, line_index, rule, snippet_at
from js_mask import plain_js
from skipped_paths import TEST_FILE

KEEP_ON = (
    "the server's certificate is not checked, so anyone on the network path can read and change this traffic; "
    "keep the check on, and trust a private CA through the ca option"
)
OLD_TLS = "SSL 3, TLS 1.0 and TLS 1.1 are broken or withdrawn; use TLSv1.2 or later"

# A function body that returns nothing useful, and an optional TypeScript return type before it.
ACCEPTS = r"(?:undefined|null|true|void 0)"
EMPTY_BODY = rf"\{{\s*(?:return\b(?:\s*{ACCEPTS})?\s*(?:;\s*)?)?\}}"
RETURN_TYPE = r"\s*(?::[^=;{}()]{0,60})?"
AFTER_KEY = r"['\"]?\s*(?:\]\s*)?"
# All but IN_ADDRESS are matched against plain_js() output, where comments are spaces.
CHECK_OFF = re.compile(
    # not "ok ? options.strictSSL : false"; and Node keeps checking for 0, so only false counts
    rf"(?:(?<![\w$.])(?:rejectUnauthorized|strictSSL)['\"]?\s*:|(?<![\w$])(?:rejectUnauthorized|strictSSL){AFTER_KEY}=(?!=))"
    r"\s*(?:false|!1)\b"
    rf"|\bNODE_TLS_REJECT_UNAUTHORIZED{AFTER_KEY}[:=](?!=)\s*['\"]?0\b"
    rf"|\bcheckServerIdentity{AFTER_KEY}[:=]\s*(?:async\s+)?(?:\([^()]{{0,200}}\){RETURN_TYPE}|[\w$]{{1,60}}\s*)=>"
    rf"\s*(?:{ACCEPTS}|{EMPTY_BODY})"
    rf"|\bcheckServerIdentity{AFTER_KEY}(?:[:=]\s*(?:async\s+)?function\s*(?:[\w$]{{1,60}}\s*)?)?"
    rf"\([^()]{{0,200}}\){RETURN_TYPE}{EMPTY_BODY}"
)
VERSION_SET = re.compile(
    rf"\b(?:minVersion|maxVersion|DEFAULT_MIN_VERSION|secureProtocol){AFTER_KEY}[:=](?!=)\s*(?=['\"])"
)
OLD_VERSION = re.compile(
    r"['\"`](?:TLSv1(?:\.1|(?:_1)?(?:_client|_server)?_method)?|SSLv[23](?:_client|_server)?_method)['\"`]"
)
IN_ADDRESS = re.compile(r"sslmode=no-verify|sslaccept=accept_invalid_certs")


@rule("KS008")
def ks008_tls_off(name: str, language: str, text: str) -> Iterator[Finding]:
    """A TLS connection that does not check the server's certificate (JS/TS)."""
    if language not in ("javascript", "typescript") or TEST_FILE.search(name):
        return
    code = plain_js(text)
    found = [(match.start(), "high", KEEP_ON) for match in CHECK_OFF.finditer(code)]
    for match in IN_ADDRESS.finditer(text):
        if code.startswith("ssl", match.start()):  # not in a comment
            found.append((match.start(), "high", KEEP_ON))
    for match in VERSION_SET.finditer(code):
        if OLD_VERSION.match(text, match.end()):
            found.append((match.start(), "medium", OLD_TLS))
    lines, starts = line_index(text)
    by_line = {}
    for offset, severity, message in sorted(found, key=lambda problem: problem[1]):  # high before medium
        by_line.setdefault(bisect.bisect_right(starts, offset), (severity, message))
    for line, (severity, message) in sorted(by_line.items()):
        yield Finding("KS008", severity, name, line, message, snippet_at(lines, line))
