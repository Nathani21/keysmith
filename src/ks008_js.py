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

# All but the last are matched against plain_js() output.
CHECK_OFF = re.compile(
    r"(?:(?<![\w$.])(?:rejectUnauthorized|strictSSL)['\"]?\s{0,9}:"  # not "ok ? options.strictSSL : false"
    r"|(?<![\w$])(?:rejectUnauthorized|strictSSL)['\"]?\s{0,9}\]?\s{0,9}=(?!=))\s{0,9}(?:false|!1|0)\b"
    r"|\bNODE_TLS_REJECT_UNAUTHORIZED['\"]?\s{0,9}\]?\s{0,9}[:=](?!=)\s{0,9}['\"]?0\b"
    r"|\bcheckServerIdentity\s{0,9}(?::|=(?![=>]))\s{0,9}(?:async\s{1,9})?(?:\([^()]{0,200}\)|[\w$]{1,60})\s{0,9}=>"
    r"\s{0,9}(?:undefined|null|true|void 0|\{\s{0,99}(?:return(?:\s{1,9}(?:undefined|null|true))?\s{0,9};?\s{0,99})?\})"
    r"|\bcheckServerIdentity\s{0,9}(?::\s{0,9}function\s{0,9})?\([^()]{0,200}\)\s{0,9}"
    r"\{\s{0,99}(?:return(?:\s{1,9}(?:undefined|null|true))?\s{0,9};?\s{0,99})?\}"
)
VERSION_SET = re.compile(
    r"\b(?:minVersion|maxVersion|DEFAULT_MIN_VERSION|secureProtocol)['\"]?\s{0,9}[:=](?!=)\s{0,9}(?=['\"])"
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
    seen = set()
    for offset, severity, message in sorted(found):
        line = bisect.bisect_right(starts, offset)
        if line not in seen:
            seen.add(line)
            yield Finding("KS008", severity, name, line, message, snippet_at(lines, line))
