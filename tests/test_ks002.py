"""KS002: predictable random generators used to make tokens, codes, keys, salts and passwords."""

import time

import pytest

import scan_js_2 as js
import scan_python_2 as py
from speed import MAX_SECONDS

PY_BAD = [
    "import random\ntoken = ''.join(random.choice(chars) for _ in range(32))",
    'import random\notp = random.randint(100000,999999)',
    'import random\nself.reset_token = str(random.random())',
    "import random\nuser['otp'] = random.randint(1,9)",
    'import random\nUser(api_key=random.getrandbits(128))',
    "import random\nd = {'session_id': random.random()}",
    "import random\ndef generate_token(n):\n    return ''.join(random.choices(c, k=n))",
    'import random\nrng = random.Random()\nsalt = rng.randbytes(16)',
    'import random\nimport numpy as np\niv = np.random.bytes(16)',
    'import random\nfrom random import choice as c\npin = c(d)',
    "import random\ndef make_otp():\n    code = ''\n    for i in range(6):\n        code += str(random.randint(0,9))\n    return code",
    'import random\nverification_code = random.randint(1,2)',
    'import random\ngen_token = lambda: random.random()',
]

PY_OK = [
    'import random\ndelay = random.random()',
    'import random\ntoken = secrets.token_hex(random.randint(16,32))',
    'import random\nrng = random.SystemRandom()\ntoken = rng.choice(c)',
    'import random\ntoken = random.SystemRandom().choice(c)',
    'import random\ntoken_count = random.randint(1,9)',
    'import random\nnext_token = random.choice(v)',
    'import random\nif random.random() < 0.1:\n    token = refresh()',
    'import random\ndef get_token():\n    time.sleep(random.random())\n    return fetch()',
    'import random\ndef create_token():\n    delay = random.random()\n    return delay',
    'import random\nrandom_key = random.choice(list(d))',
    'import random\ndef render_token():\n    return random.random()',
    'import random\n# token = random.random()',
    'import random\ntoken = make(length=random.randint(1,2))',
]

JS_BAD = [
    'const token = Math.random().toString(36).slice(2);',
    'let otp = Math.floor(100000 + Math.random() * 900000)',
    'user.resetToken = Math.random()',
    'const u = { id: 1, sessionId: Math.random() }',
    "function generateToken() {\n  let r = ''\n  for (let i = 0; i < 9; i++) {\n    r += chars.charAt(Math.floor(Math.random() * chars.length))\n  }\n  return r\n}",
    'const generateOtp = () => Math.floor(Math.random()*1e6)',
    "const token = Array.from({ length: 32 }, () => {\n  return c[Math.floor(Math.random()*62)]\n}).join('')",
    'const token = `tok_${Date.now()}_${Math.random()}`',
    'class A {\n  private async createPassword(len: number): Promise<string> {\n    return Math.random().toString()\n  }\n}',
    'const apiKey: string =\n  Math.random().toString(36)',
    "session['csrf'] = Math.random()",
    'const pin = _.random(1000, 9999)',
    'const token = `a{ ${ {a:1}.a } ${Math.random()}`',
    'exports.newApiKey = function () { return Math.random() }',
]

JS_OK = [
    'const x = Math.random()',
    '// const token = Math.random()',
    'const token = getToken()\nconst d = Math.random()',
    'const token = getToken()\nfoo(Math.random())',
    'function TokenList() {\n  const color = Math.random()\n}',
    "const s = 'token = Math.random()'",
    'if (Math.random() < 0.1) token = refresh()',
    'function getToken() {\n  setTimeout(go, Math.random() * 500)\n}',
    'const user = { token: t, delay: Math.random() }',
    'function generateToken() { return crypto.randomBytes(32) }\nconst p = Math.random()',
    'const TokenCard = () => Math.random()',
    'const token = cond ? 1 : 2; const w = Math.random()',
    '/* token = \n Math.random() */',
    'const re = /[\'"`]/; \nconst a = Math.random()',
]


def found(script, filename, source, tmp_path):
    (tmp_path / filename).write_text(source + "\n", encoding="utf-8")
    result = script.scan_path(tmp_path)
    assert {f.rule for f in result.findings} <= {"KS002"}
    return [f.line for f in result.findings]


@pytest.mark.parametrize("source", PY_BAD)
def test_python_predictable_secrets_are_flagged(tmp_path, source):
    assert len(found(py, "auth.py", source, tmp_path)) == 1


@pytest.mark.parametrize("source", PY_OK)
def test_python_safe_code_is_not_flagged(tmp_path, source):
    assert found(py, "safe.py", source, tmp_path) == []


@pytest.mark.parametrize("source", JS_BAD)
def test_js_predictable_secrets_are_flagged(tmp_path, source):
    assert len(found(js, "auth.ts", source, tmp_path)) == 1


@pytest.mark.parametrize("source", JS_OK)
def test_js_safe_code_is_not_flagged(tmp_path, source):
    assert found(js, "safe.ts", source, tmp_path) == []


def test_finding_fields(tmp_path):
    (tmp_path / "a.js").write_text("// reset\nconst token = Math.random();\n", encoding="utf-8")
    finding = js.scan_path(tmp_path).findings[0]
    assert (finding.rule, finding.severity, finding.path, finding.line) == ("KS002", "high", "a.js", 2)
    assert finding.message.startswith("Math.random() is predictable")
    assert finding.snippet == "const token = Math.random();"


@pytest.mark.parametrize(
    "identifier, expected",
    [
        ("token", True), ("resetToken", True), ("API_KEY", True), ("otpCode", True), ("session_id", True),
        ("backup_codes", True), ("newPassword", True), ("iv", True),
        ("token_count", False), ("next_token", False), ("sort_key", False), ("zip_code", False),
        ("user_id", False), ("tokenizer", False), ("pinned", False), ("div", False), ("color", False),
    ],
)
def test_is_secret_name(identifier, expected):
    assert py.is_secret_name(identifier) is expected
    assert js.is_secret_name(identifier) is expected


@pytest.mark.parametrize(
    "source",
    ["a`b${c}`d", "'x'y\"", "`${`a${1}`}`{}", "// x\r\n'a\\'b'", "`open ${", "/* open", "'\\", "a / b / c", "`\\`${x}`"],
)
def test_blanking_js_keeps_every_offset(source):
    plain = js.plain_js(source)
    assert len(plain) == len(source)
    assert [i for i, c in enumerate(plain) if c in "\r\n"] == [i for i, c in enumerate(source) if c in "\r\n"]


@pytest.mark.parametrize(
    "before, line, times, after, count",
    [
        ("", "const token = Math.random();\n", 20_000, "", 20_000),
        ("function makeToken() {\n", "  r += x[Math.random()]\n", 20_000, "}\n", 20_000),
        ("", "{", 50_000, "Math.random();", 0),
    ],
    ids=["many tokens", "one long function", "deep nesting"],
)
def test_js_large_files_stay_fast(before, line, times, after, count):
    # Built here, not in the parameters: pytest puts parameters in the test's name,
    # and Windows refuses names this long.
    source = before + line * times + after
    started = time.perf_counter()
    findings = sum(1 for _ in js.ks002_insecure_randomness("a.js", "javascript", source))
    elapsed = time.perf_counter() - started
    assert findings == count
    assert elapsed < MAX_SECONDS


# --- Review follow-ups (PR #9) -------------------------------------------------------


@pytest.mark.parametrize(
    "source, call",
    [
        ("from numpy.random import randint\notp = randint(100000, 999999)", "numpy.random.randint()"),
        ("from numpy.random import choice as pick\npin = pick(d)", "numpy.random.choice()"),
        ("from random import choice as pick\npin = pick(d)", "random.choice()"),
        ("import random as secrets\ntoken = secrets.getrandbits(128)", "secrets.getrandbits()"),
        ("import random\nreset_token = 'r-{value}'.format(value=random.getrandbits(128))", "random.getrandbits()"),
        ("import random\ntokens = [random.randint(0, 9) for _ in range(16)]", "random.randint()"),
        ("import random\npasswords = random.sample(words, 4)", "random.sample()"),
        # a name reused in one function does not hide the import from another
        ("import random\ndef a(random):\n    return random\ndef b():\n    token = random.randint(0, 9)", "random.randint()"),
        ("from random import choice\ndef a():\n    for choice in x: pass\ndef b():\n    pin = choice(d)", "random.choice()"),
        ("def make_token():\n    import random\n    return random.random()", "random.random()"),
        ("import random\nrng = random.Random()\ndef make_token():\n    return rng.random()", "rng.random()"),
    ],
)
def test_python_review_forms_are_flagged_and_named(tmp_path, source, call):
    (tmp_path / "auth.py").write_text(source + "\n", encoding="utf-8")
    findings = py.scan_path(tmp_path).findings
    assert [f.message.split(" is ")[0] for f in findings] == [call]


@pytest.mark.parametrize(
    "source",
    [
        "from numpy.random import randint\nx = randint(0, 9)",
        "from numpy.random import default_rng\ntoken = default_rng",
        "import random\nmax_tokens = random.randint(100, 500)",
        "import random\ndef make_token(random):\n    return random.random()",
        "import random\nmake_token = lambda random: random.random()",
        "import random\ndef make_token():\n    random = SystemRandom()\n    return random.random()",
        "import random\nrandom = random.SystemRandom()\ndef make_token():\n    return random.random()",
        "import secrets, random\ntoken = secrets.token_hex(random.randint(16, 32))",
    ],
)
def test_python_review_look_alikes_are_not_flagged(tmp_path, source):
    assert found(py, "safe.py", source, tmp_path) == []


@pytest.mark.parametrize(
    "source, line",
    [
        ("const re = /`/;\nconst token = Math.random();", 2),
        ("s.replace(/[`'\"/]/g, '');\nconst token = Math.random();", 2),
        ("const half = a / b; const token = Math.random() / 2;", 1),
        ("const w = (a + b) / 2; const token = `x${Math.random() / 3}`;", 1),
        ("const token = window.Math.random ();", 1),
        ("function makeToken() { if (a) { { return Math.random() } } }", 1),
        ("const tokens = ids.map(() => { return Math.random() });", 1),
        ("return <b>{a}</b>;\nconst token = Math.random(); // </b>", 2),
    ],
)
def test_js_review_forms_are_flagged(tmp_path, source, line):
    assert found(js, "auth.ts", source, tmp_path) == [line]


@pytest.mark.parametrize(
    "source",
    [
        "const token = secureMath.random();",
        "const token = my_.random();",
        "const token = Math.random;",
        "const re = /token = Math.random()/;",
        "function makeToken() { function colour() { return Math.random() } }",
    ],
)
def test_js_review_look_alikes_are_not_flagged(tmp_path, source):
    assert found(js, "safe.ts", source, tmp_path) == []


@pytest.mark.parametrize(
    "piece, times, calls",
    [("{", 10_000, 10_000), ("=/[", 100_000, 1), ("x = /a", 100_000, 1)],
    ids=["nested blocks", "unfinished regex", "one unclosed slash"],
)
def test_js_awkward_files_stay_fast(piece, times, calls):
    source = piece * times + "Math.random();" * calls
    started = time.perf_counter()
    assert list(js.ks002_insecure_randomness("a.js", "javascript", source)) == []
    assert time.perf_counter() - started < MAX_SECONDS


@pytest.mark.parametrize("name", ["reset_token", "session_id", "one_time_password", "user_salt", "api_key", "otp"])
def test_functions_named_for_the_secret_are_flagged(name):
    source = f"import random\ndef {name}():\n    return str(random.random())\n"
    assert [f.line for f in py.ks002_insecure_randomness("a.py", "python", source)] == [3]
    camel = name.split("_")[0] + "".join(word.title() for word in name.split("_")[1:])
    source = f"function {camel}() {{\n  return Math.random().toString(36);\n}}\n"
    assert [f.line for f in js.ks002_insecure_randomness("a.js", "javascript", source)] == [2]


@pytest.mark.parametrize("name", ["check_token", "send_otp", "tokenize", "refresh_token", "token_delay", "with_token", "passport"])
def test_functions_that_use_a_secret_are_not_flagged(name):
    source = f"import random\ndef {name}():\n    return random.random()\n"
    assert list(py.ks002_insecure_randomness("a.py", "python", source)) == []
