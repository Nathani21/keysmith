"""KS005: keys, passwords and tokens written in the code.

Keys in a provider's format are joined from pieces here, because GitHub refuses a push that contains one.
"""

import re
import time
from pathlib import Path

import pytest

import scan_js_4 as js
import scan_python_5 as py
import scan_secrets as anywhere
from speed import MAX_SECONDS

RANDOM = "k9Jd8sLq2" * 10
LONG = "k3jh4k5jh34k5jh3k4j5h"


def found(script, filename, source, tmp_path):
    """(line, severity) of every KS005 finding."""
    target = tmp_path / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source + "\n", encoding="utf-8")
    result = script.scan_path(tmp_path)
    assert not result.skipped
    assert {f.rule for f in result.findings} <= {"KS005"}
    return [(f.line, f.severity) for f in result.findings]


@pytest.mark.parametrize(
    "source, expected",
    [
        ("SECRET_KEY = 'django-insecure-8f$k2(x9a!b@c3d4e5'", (1, "high")),
        ("SECRET_KEY = 'supersecretkey'", (1, "high")),
        ("password = 'Tr0ub4dor'", (1, "high")),
        ("app.config['SECRET_KEY'] = 'a9d8f7a6s5d4f3a2s1'", (1, "high")),
        ("connect(host=h, password='hunter2222')", (1, "high")),
        ("settings = {'db_pass': 'hunter2222'}", (1, "high")),
        ("def connect(db_password='s3cretpw'):\n    pass", (1, "high")),
        ("if password == 'letmein99':\n    pass", (1, "high")),
        (f"class A:\n    api_key: str = '{LONG}'", (2, "high")),
        ("import os\nK = os.getenv('JWT_SECRET', 'dev-secret')", (2, "medium")),
        ("import os\nK = os.environ.get('JWT_SECRET') or 'devsecret'", (2, "medium")),
        ("from decouple import config\nK = config('SECRET_KEY', default='devsecret')", (2, "medium")),
        ("import os\nK = os.getenv('JWT_SECRET', 'dev')", (2, "medium")),
        ("password = 'Flavour2024x'", (1, "high")),
        ("password = 'Xk9insertQ2mZ'", (1, "high")),
        ("password = 'Pa{ss}word2024'", (1, "high")),
        ("password = '$ecretKey9xq'", (1, "high")),
        ("import jwt\nkey = load()\ncfg.key = 'abc'\njwt.encode(p, cfg.key)", (3, "high")),
        ("import jwt\nclass Config:\n    KEY = 'abc'\njwt.encode(p, Config.KEY)", (3, "high")),
        ("import jwt\nclass A:\n    KEY = 'abc'\n    def f(self, p):\n        return jwt.encode(p, self.KEY)", (3, "high")),
        ("import jwt\nt = jwt.encode(p, 'secret', algorithm='HS256')", (2, "high")),
        ("import jwt\nKEY = 'abc'\ndef f(p):\n    return jwt.encode(p, KEY)", (2, "high")),
        ("from jose import jwt\njwt.decode(t, 's', algorithms=['HS256'])", (2, "high")),
        ("import hmac\nhmac.new(b'mykey', m, 'sha256')", (2, "high")),
        ("import hmac, hashlib\nhmac.new(hashlib.sha256(b'mykey').digest(), m, 'sha256')", (2, "high")),
        ("from cryptography.fernet import Fernet\nf = Fernet(b'x9')", (2, "high")),
        ("from Crypto.Cipher import AES\nAES.new('This is a key123'.encode(), AES.MODE_GCM)", (2, "high")),
        ("from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nAESGCM(bytes.fromhex('00ff'))", (2, "high")),
        ("from itsdangerous import URLSafeTimedSerializer\ns = URLSafeTimedSerializer('abc')", (2, "high")),
    ],
)
def test_python_secrets_are_flagged(tmp_path, source, expected):
    assert found(py, "app.py", source, tmp_path) == [expected]


@pytest.mark.parametrize(
    "source",
    [
        "import os\npassword = os.environ['DB_PASSWORD']",
        "import os\nkey = os.getenv('API_KEY', '')\nother = os.getenv('PORT', '8000')",
        "TOKEN_URL = 'https://auth.acme.io/oauth2/token1'",
        "password = 'your-password-1'",
        "password = 'example_password1'\napi_key = '<your key 1234567890>'\ntoken = '{{ TOKEN_12345678901 }}'",
        "password = '$DB_PASSWORD'\nsecret_key = '${SECRET_KEY_12345}'\ndb_password = '{password1}'",
        "import jwt\nkey = 'cache-slot'\njwt.encode(p, settings.key)",
        "import jwt\nclass A:\n    key = 'cache-slot'\njwt.encode(p, key)",
        "api_key = 'YOUR_API_KEY_123456'",
        "PASSWORD = 'password'\ntoken = 'access_token'\npassword_field = 'password1'",
        "errors = {'invalid_password': 'wrong_password_1', 'password': 'Password'}",
        "pass_through = 'hunter2222'",
        "secret_key = 'x' * 32",
        f"public_key = '{LONG}'",
        "import jwt\njwt.encode(p, settings.KEY)\ndef f(key):\n    return jwt.encode(p, key)\nkey = 'abc'",
        "import hmac\nhmac.new(b'WebAppData', t, 'sha256')",
        "token = r'[-!#$%&*+.^_`|~0-9a-zA-Z]+'",
        "CREDENTIALS_KEY = 'google_oauth2_credentials.model'",
    ],
)
def test_python_look_alikes_are_not_flagged(tmp_path, source):
    assert found(py, "app.py", source, tmp_path) == []


@pytest.mark.parametrize(
    "source, expected",
    [
        ("const t = jwt.sign(p, 'secret', o);", (1, "high")),
        ("const t = jwt.sign({ id: u.id, x: [1, 2] }, `secret`);", (1, "high")),
        ("const KEY = 'abc';\njwt.verify(t, KEY, cb);", (1, "high")),
        ("const s = process.env.JWT_SECRET || 'fallback';", (1, "medium")),
        ("const s = process.env['JWT_SECRET'] ?? `fallback`;", (1, "medium")),
        ("const s = process.env.JWT_SECRET || 'dev';", (1, "medium")),
        ("const password = 'Tr0\\'ub4dor';", (1, "high")),
        ("app.use(session({ resave: false, secret: 'keyboard cat' }));", (1, "high")),
        ("app.use(cookieParser('s3'));", (1, "high")),
        ("createHmac('sha256', 'key').update(x);", (1, "high")),
        ("createCipheriv('aes-256-gcm', Buffer.from('abcd1234', 'utf8'), iv);", (1, "high")),
        ("CryptoJS.AES.encrypt(m, 'pass phrase');", (1, "high")),
        ("await new SignJWT(p).sign(new TextEncoder().encode('secret'));", (1, "high")),
        ("const c = {\n  user: 'a',\n  password: 'Tr0ub4dor',\n};", (3, "high")),
        ("if (password === 'admin1234') {}", (1, "high")),
        (f"const apiKey: string = '{LONG}';", (1, "high")),
        (f"const c = {{ \"client_secret\": \"{LONG}\" }};", (1, "high")),
        (f"conf['api_key'] = '{LONG}';", (1, "high")),
    ],
)
def test_js_secrets_are_flagged(tmp_path, source, expected):
    assert found(js, "app.ts", source, tmp_path) == [expected]


@pytest.mark.parametrize(
    "source",
    [
        "// jwt.sign(p, 'secret')",
        "jwt.sign(p, process.env.JWT_SECRET);\njwt.verify(t, getKey, cb);",
        "const f = (key) => createHmac('sha256', key);\nconst key = 'abc';",
        "const KEY = process.env.K;\ncreateHmac('sha256', KEY);",
        "const { password } = req.body;",
        "const t = { password: 'Password', passwordLabel: 'Enter 12345678' };",
        "const token = `Bearer ${x}12345678901`;",
        "const errors = { invalidPassword: 'auth/wrong-password1' };",
        "createHmac('sha256', 'WebAppData');",
        "const s = process.env.NODE_ENV || 'development';",
        "const x = <input type='password' autoComplete='current-password1' />;",
    ],
)
def test_js_look_alikes_are_not_flagged(tmp_path, source):
    assert found(js, "app.tsx", source, tmp_path) == []


KNOWN = {
    "aws": "AKIA" + "QWERTYUIOP234567",
    "stripe": "sk_" + "live_" + RANDOM[:30],
    "flutterwave": "FLWSECK" + "-" + RANDOM[:32] + "-X",
    "github": "gh" + "p_" + RANDOM[:36],
    "gitlab": "glpat" + "-" + RANDOM[:20],
    "slack": "xox" + "b-1" + RANDOM[:30],
    "openai": "sk-" + "proj-" + RANDOM[:40],
    "anthropic": "sk-" + "ant-" + RANDOM[:40],
    "sendgrid": "SG" + "." + RANDOM[:22] + "." + RANDOM[:43],
    "npm": "npm" + "_" + RANDOM[:36],
    "telegram": "987654321" + ":AA" + RANDOM[:33],
    "private key": "-----BEGIN RSA " + "PRIVATE KEY-----\\n" + RANDOM[:64],
    "database": "postgres://bob:" + "h4x0rpw@db.acme.io/app",
}


@pytest.mark.parametrize("kind", KNOWN)
@pytest.mark.parametrize("filename, line", [("app.py", "K = '{}'"), ("app.js", "// old key: {}")])
def test_known_formats_are_flagged_in_code_and_comments(tmp_path, kind, filename, line):
    assert found(anywhere, filename, line.format(KNOWN[kind]), tmp_path) == [(1, "critical")]


def test_google_key_is_medium_because_web_apps_publish_it(tmp_path):
    assert found(anywhere, "app.js", "const k = '" + "AIza" + RANDOM[:35] + "'", tmp_path) == [(1, "medium")]


@pytest.mark.parametrize(
    "source",
    [
        "AWS = 'AKIA" + "IOSFODNN7EXAMPLE'",
        "if '-----BEGIN PRIVATE KEY-----' in text:\n    pass",
        "D = 'postgres://postgres:hunter2222@localhost/app'",
        "D = 'postgres://user:password@db.acme.io/app'",
        "D = f'postgres://{user}:{password}@db.acme.io/app'",
        "D = 'https://acme.io/a:b@c'",
    ],
)
def test_known_format_look_alikes_are_not_flagged(tmp_path, source):
    assert found(anywhere, "app.py", source, tmp_path) == []


@pytest.mark.parametrize("host", ["localhost.acme.io", "127.acme.io", "10.0.0.5"])
def test_hosts_that_only_look_local_are_flagged(tmp_path, host):
    assert found(anywhere, "app.py", f"D = 'postgres://bob:h4x0rpw@{host}/app'", tmp_path) == [(1, "critical")]


@pytest.mark.parametrize("host", ["localhost", "localhost:5432", "127.0.0.1", "0.0.0.0", "db", "db.example.com"])
def test_local_hosts_are_not_flagged(tmp_path, host):
    assert found(anywhere, "app.py", f"D = 'postgres://bob:h4x0rpw@{host}/app'", tmp_path) == []


def test_a_line_keeps_its_most_severe_finding(tmp_path):
    source = "K = ['" + "AIza" + RANDOM[:35] + "', '" + KNOWN["database"] + "']"
    assert found(anywhere, "app.py", source, tmp_path) == [(1, "critical")]


@pytest.mark.parametrize("filename", ["tests/helpers.py", "test_app.py", "examples/demo.py"])
def test_only_provider_keys_are_flagged_in_test_files(tmp_path, filename):
    source = f"password = 'Tr0ub4dor'\nD = '{KNOWN['database']}'\nK = '{KNOWN['github']}'"
    assert found(py, filename, source, tmp_path) == []
    assert found(anywhere, filename, source, tmp_path) == [(3, "critical")]


@pytest.mark.parametrize("filename", ["app.test.ts", "__tests__/app.ts"])
def test_js_test_files_are_left_out(tmp_path, filename):
    assert found(js, filename, "jwt.sign(p, 'secret');", tmp_path) == []


def report(script, filename, source, tmp_path):
    (tmp_path / filename).write_text(source + "\n", encoding="utf-8")
    result = script.scan_path(tmp_path)
    assert result.findings
    return script.to_json(result) + script.to_text(result)


@pytest.mark.parametrize("kind", KNOWN)
@pytest.mark.parametrize("line", ["K = '{}'", "K = 1  # {}", 'K = """\n{}\n"""'], ids=["string", "comment", "block"])
def test_report_never_repeats_a_known_key(tmp_path, kind, line):
    text = report(anywhere, "app.py", line.format(KNOWN[kind]), tmp_path)
    if kind == "database":
        assert "h4x0rpw" not in text  # the server name may be shown
    else:
        assert KNOWN[kind][-10:] not in text and RANDOM[5:20] not in text


@pytest.mark.parametrize(
    "script, filename, source",
    [
        (py, "app.py", "login(user='bob', password='Tr0ub4dor')"),
        (py, "app.py", "password = 'Tr0\\'ub4dor'"),
        (py, "app.py", "password = '''Tr0ub4dor'''"),
        (py, "app.py", "import os\nK = os.getenv('JWT_SECRET', 'Tr0ub4dor')"),
        (py, "app.py", "prefix = ''; password = 'Tr0ub4dor'"),
        (js, "app.js", "const prefix = ''; const password = 'Tr0ub4dor';"),
        (js, "app.js", "/* don't */ const password = 'Tr0ub4dor';"),
        (js, "app.js", "jwt.sign(p, `Tr0ub4dor`)"),
        (js, "app.js", "const c = { password: \"Tr0ub4dor\", other: 'Tr0ub4dor' }"),
    ],
)
def test_report_never_repeats_a_password(tmp_path, script, filename, source):
    assert "ub4dor" not in report(script, filename, source, tmp_path)


def test_report_never_repeats_a_token_without_digits(tmp_path):
    token, second = "glpat" + "-" + "AbCdEfGhIjKlMnOpQrStUvWx", "gh" + "p_" + "QrStUvWxYz" * 3 + "AbCdEf"
    text = report(anywhere, "app.py", f"K = 1  # old: {token} {second}", tmp_path)
    assert "MnOp" not in text and "UvWx" not in text


def test_snippet_keeps_the_name_of_the_setting(tmp_path):
    text = report(py, "a.py", "import os\nos.getenv('JWT_SECRET', 'devsecret')", tmp_path)
    assert "os.getenv('JWT_SECRET', '****')" in text


HOSTILE = {
    "open calls": "jwt.sign(" * 50_000,
    "many keys": "\n".join(f"const k{i} = 'a'; jwt.sign(p, k{i});" for i in range(8_000)),
    "long name": "secret" * 80_000,
    "long name after a call": "createHmac('sha256', k); " + "a" * 400_000,
    "open strings": "password = '" * 40_000,
    "open addresses": "postgres://a:" * 40_000,
    "open private key": "-----BEGIN PRIVATE KEY-----" + "\\n" * 200_000,
}


@pytest.mark.parametrize("kind", HOSTILE)
def test_hostile_files_stay_fast(kind):
    started = time.perf_counter()
    list(js.ks005_hardcoded_secret("a.js", "javascript", HOSTILE[kind]))
    list(anywhere.ks005_known_key("a.js", "javascript", HOSTILE[kind]))
    assert time.perf_counter() - started < MAX_SECONDS


def test_this_file_has_no_whole_key():
    """GitHub's push protection would stop the push."""
    source = Path(__file__).read_text(encoding="utf-8")
    assert not [what for _, what, pattern in anywhere.KNOWN_KEYS if re.search(pattern, source)]


@pytest.mark.parametrize("start", ["session({ secret:", "session({ secret: ["])
def test_js_long_spaces_before_a_secret_stay_fast(start):
    started = time.perf_counter()
    list(js.ks005_hardcoded_secret("a.js", "javascript", start + " " * 300_000))
    assert time.perf_counter() - started < MAX_SECONDS
