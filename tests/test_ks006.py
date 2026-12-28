"""KS006: secrets compared with == or ===."""

import time

import pytest

import scan_js_5 as js
import scan_python_6 as py
from speed import MAX_SECONDS

IMPORTS = "import hmac, hashlib, os, base64\n"
MAC = "hmac.new(k, b, 'sha256')"
JS_MAC = "crypto.createHmac('sha256', k).update(b).digest('hex')"


def found(script, filename, source, tmp_path):
    """(line, "HMAC" or "secret", severity) of every KS006 finding."""
    target = tmp_path / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source + "\n", encoding="utf-8")
    result = script.scan_path(tmp_path)
    assert not result.skipped
    return [
        (f.line, "HMAC" if f.message.startswith("an HMAC") else "secret", f.severity)
        for f in result.findings
        if f.rule == "KS006"
    ]


@pytest.mark.parametrize(
    "source, line",
    [
        (f"ok = {MAC}.hexdigest() == given", 2),
        (f"ok = given != {MAC}.digest()", 2),
        (f"e = {MAC}.hexdigest()\nok = e == given", 3),
        (f"mac = {MAC}\nok = mac.hexdigest() == given", 3),
        (f"e = 'sha256=' + {MAC}.hexdigest()\nok = given == e", 3),
        (f"e = f'v0={{{MAC}.hexdigest()}}'\nok = given == e", 3),
        (f"e = base64.b64encode({MAC}.digest()).decode()\nok = e == given", 3),
        (f"self.e = {MAC}.hexdigest()\nok = self.e[:16] == given", 3),
        ("ok = hmac.digest(k, b, 'sha256') == given", 2),
        ("e: bytes = hmac.digest(k, b, 'sha256')\nok = e == given", 3),
        (f"if (e := {MAC}.digest()) == given:\n    pass", 2),
        (f"if e := {MAC}.digest():\n    ok = e == given", 3),
        (f"e = {MAC}\ne = e.hexdigest()\nok = e == given", 4),
        (f"e = {MAC}.digest()\ne: bytes\nok = e == given", 4),
        (f"e = 'sha256='\ne += {MAC}.hexdigest()\nok = e == given", 4),
        (f"class Signer:\n    def f(self, b):\n        self.sig = {MAC}.digest()\nclass Verifier:\n    def g(self, b):\n        e = {MAC}.digest()\n        return e == self.sig\n", 8),
        (f"class Verifier:\n    def g(self, b):\n        e = {MAC}.digest()\n        return e == self.sig\nclass Signer:\n    def f(self, b):\n        self.sig = {MAC}.digest()\n", 5),
        (f"EXPECTED = {MAC}.digest()\nok = EXPECTED == given", 3),
        (f"def sign(b):\n    v = {MAC}.digest()\n    return v\ndef check(b, v):\n    e = {MAC}.digest()\n    return e == v", 7),
        (f"class A:\n    def f(self, v):\n        return self.e == v\n    def g(self):\n        self.e = {MAC}.digest()", 4),
        ("from hmac import new\nok = new(k, b, 'md5').digest() == given", 3),
    ],
)
def test_python_hmacs_are_flagged(tmp_path, source, line):
    assert found(py, "app.py", IMPORTS + source, tmp_path) == [(line, "HMAC", "medium")]


@pytest.mark.parametrize(
    "source",
    [
        "ok = api_key == settings.API_KEY",
        "ok = request.headers.get('X-API-Key') != os.environ['API_KEY']",
        "ok = user.reset_token == token",
        "ok = auth != f'Bearer {API_TOKEN}'",
        "ok = request.args.get('hub.verify_token') == VERIFY_TOKEN",
        "ok = password == ADMIN_PASSWORD",
        "ok = password == os.getenv('ADMIN_PASSWORD')",
        "ok = token == os.getenv('TOKEN')",
        "ok = session['csrf_token'] == form['csrf_token']",
        "ok = secret == client.client_secret",
        "ok = signature == calculated  # hmac",
        "ok = given == cached == API_KEY",
        "ok = 0 < n == other or given == 'x' == y or API_KEY != given",
    ],
)
def test_python_secrets_are_flagged(tmp_path, source):
    assert found(py, "app.py", source, tmp_path) == [(1, "secret", "medium")]


@pytest.mark.parametrize(
    "source",
    [
        f"ok = hmac.compare_digest({MAC}.hexdigest(), api_key)",
        f"ok = {MAC}.digest() == {MAC}.digest()",
        f"v = {MAC}.digest()\nv = other\nok = v == given",
        "ok = 0 < n == other",
        "ok = api_key == '' or api_key == None or api_key != 0",
        "ok = token == END_TOKEN or token == '('",
        "ok = password == confirm_password",
        "ok = len(api_key) == n",
        "ok = self.secret == other.secret",
        "ok = old_token != new_token or new_cred.access_token != self.access_token",
        "ok = method == SIGNATURE_PLAINTEXT or kind == Kind.HMAC",
        "ok = encryption_key != Defaults.CLEAR or api_key == Defaults.UNSET",
        "ok = token_type == api_token_type",
        "ok = next_tokens == eos_token_id",
        "ok = key == other or event.key == k",
        f"r = post(sig={MAC}.hexdigest())\nok = r.status == code",
    ],
)
def test_python_look_alikes_are_not_flagged(tmp_path, source):
    assert found(py, "app.py", IMPORTS + source, tmp_path) == []


def test_python_signature_needs_an_hmac_in_the_file(tmp_path):
    assert found(py, "app.py", "ok = signature == inspect.signature(token)", tmp_path) == []


@pytest.mark.parametrize(
    "source, line",
    [
        (f"if ({JS_MAC} === sig) {{}}", 1),
        (f"const e = {JS_MAC};\nif (e !== given) {{}}", 2),
        ("const e = crypto\n  .createHmac('sha256', k)\n  .update(b)\n  .digest('hex')\nreturn given === e", 5),
        ("const h = createHmac('sha256', k);\nh.update(b);\nconst d = h.digest('hex');\nif (d == x) {}", 4),
        (f"const e = `sha256=${{{JS_MAC}}}`;\nif (x === e) {{}}", 2),
        ("const hash = createHmac('sha512', s).update(b).digest('hex')\nok = hash == req.headers['x-paystack-signature']", 2),
        ("const a = 1\nconst ok = createHmac('sha256', k)\n  .update(b)\n  .digest('hex') ===\n  given\nnext()", 4),
        ("const e = 'sha256=' + createHmac('sha256', k).update(b).digest('hex');\nif (given === e) {}", 2),
        ("let e = createHmac('sha256', k).update(b);\ne = e.digest('hex');\nif (e === given) {}", 3),
        (f"const e = ({JS_MAC});\nif ((e) === given) {{}}", 2),
        (f"const e = {JS_MAC};\nif (given === e!) {{}}", 2),
        (f"const EXPECTED = {JS_MAC};\nif (given === EXPECTED) {{}}", 2),
        (f"let e;\ne = {JS_MAC}\nif (given===e) {{}}", 3),
        (
            f"function sign(b) {{\n  const v = {JS_MAC};\n  return v;\n}}\n"
            f"function check(b, v) {{\n  const e = {JS_MAC};\n  return e === v;\n}}",
            7,
        ),
        (
            f"const sign = (b) => {{ const v = {JS_MAC}; return v; }};\n"
            f"const check = ({{ b, v }}) => {{\n  const e = {JS_MAC};\n  return e === v;\n}};",
            4,
        ),
        (f"const v = {JS_MAC};\nfunction f(req) {{\n  const {{ v }} = req.body;\n  const e = {JS_MAC};\n  return e === v;\n}}", 5),
        ("const hash = CryptoJS.HmacSHA256(m, k).toString();\nif (hash === given) {}", 2),
    ],
)
def test_js_hmacs_are_flagged(tmp_path, source, line):
    assert found(js, "app.js", source, tmp_path) == [(line, "HMAC", "medium")]


@pytest.mark.parametrize(
    "source",
    [
        "if (req.headers['x-api-key'] !== process.env.API_KEY) {}",
        "if (req.headers.authorization !== `Bearer ${process.env.CRON_SECRET}`) {}",
        "if (request.headers.get('authorization') !== `Bearer ${env.CRON_SECRET}`) return;",
        "if (hash !== process.env.FLW_SECRET_HASH) {}",
        "if (user.resetToken != token) {}",
        "if(apiKey===given){}",
        "if (apiKey! === given) {}",
        "if (given === config!.apiKey) {}",
        "if (user!.apiKey! !== given) {}",
        "if ((apiKey) === given) {}",
        "if ((req.headers['x-api-key'] as string) !== given) {}",
        "if(apiKey==given){}",
        "if(apiKey!==given){}",
        "if(given!=apiKey){}",
        "if (auth !== 'Bearer ' + process.env.CRON_SECRET) {}",
        "if (req.query['hub.verify_token'] === VERIFY_TOKEN) {}",
        "if (password === process.env.ADMIN_PASSWORD) {}",
        "return a ? secret === given : false;",
        "if (req.body?.secret !== webhookSecret!) {}",
        "if (apiKey.trim() === config.key && x) {}",
        "if (signature !== calculated) { createHmac; }",
    ],
)
def test_js_secrets_are_flagged(tmp_path, source):
    assert found(js, "app.ts", source, tmp_path) == [(1, "secret", "medium")]


@pytest.mark.parametrize(
    "source",
    [
        f"let v = {JS_MAC};\nv = other;\nif (v === given) {{}}",
        "if (method===SIGNATURE_PLAINTEXT) {}",
        "if (timingSafeEqual(a, Buffer.from(apiKey))) {}",
        f"const h1 = {JS_MAC};\nconst h2 = {JS_MAC};\nif (h1 === h2) {{}}",
        f"const h1 = {JS_MAC};\nconst h2 = {JS_MAC};\nif ((h1) === (h2)) {{}}",
        "if (!apiKey === given) {}",
        "if (typeof apiKey === 'string' || apiKey === undefined || apiKey == null) {}",
        "if (token === '(' || token === lastToken || node.token === t) {}",
        "if (password === confirmPassword) {}",
        "if (prevProps.apiKey !== this.props.apiKey) {}",
        "if (apiKey.length === n) {}",
        "if (e.key === k || tokenType === accessTokenType) {}",
        "if (idToken !== firstToken) {}",
        "// if (apiKey === x) {}",
        "const f = (apiKey) => y;",
        "x = apiKey; y === z;",
        "if (signature === other) {}",
        "const s = apiKey\na === b\nlog(secret)",
        "const r = await send(createHmac('sha256', k));\nif (r.status === code) {}",
    ],
)
def test_js_look_alikes_are_not_flagged(tmp_path, source):
    assert found(js, "app.tsx", source, tmp_path) == []


@pytest.mark.parametrize(
    "script, filename, source",
    [(py, "tests/test_app.py", "assert api_key == made"), (js, "app.test.ts", "if (apiKey === made) {}")],
)
def test_test_files_are_left_out(tmp_path, script, filename, source):
    assert found(script, filename, source, tmp_path) == []


HOSTILE = {
    "many operators": "hmac;" + "a === " * 80_000,
    "open brackets": "key === (" * 50_000,
    "many hmacs": "\n".join(f"const a{i} = createHmac('x', k); if (a{i} === key{i}) {{}}" for i in range(6_000)),
    "open templates": "key === `${" * 40_000,
    "long name": "hmac const " + "a" * 400_000,
    "spaces": "key ===" + " " * 400_000,
    "long strings": "createHmac;" + f"const a = '{'x' * 380}';\n" * 1_000 + "apiKey === b",
}


@pytest.mark.parametrize("kind", HOSTILE)
def test_js_hostile_files_stay_fast(kind):
    started = time.perf_counter()
    list(js.ks006_timing("a.js", "javascript", HOSTILE[kind]))
    assert time.perf_counter() - started < MAX_SECONDS


def test_python_large_files_stay_fast():
    source = "import hmac\n" + "\n".join(f"a{i} = hmac.new(k)\nb = a{i} == c" for i in range(6_000))
    started = time.perf_counter()
    assert len(list(py.ks006_timing("a.py", "python", source))) == 6_000
    assert time.perf_counter() - started < MAX_SECONDS
