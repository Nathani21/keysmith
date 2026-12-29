"""KS007: password hashing and key derivation that is too fast, or has a fixed salt."""

import time

import pytest

import scan_js_6 as js
import scan_python_7 as py
from speed import MAX_SECONDS

HASHLIB = "import hashlib, os\n"
CRYPTOGRAPHY = (
    "from cryptography.hazmat.primitives import hashes\n"
    "from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC\n"
    "from cryptography.hazmat.primitives.kdf.scrypt import Scrypt\n"
    "from cryptography.hazmat.primitives.kdf.argon2 import Argon2id\n"
)
KDF = "from Crypto.Protocol.KDF import PBKDF2, bcrypt, scrypt\nfrom Crypto.Hash import SHA512\n"


def found(script, filename, source, tmp_path):
    """(line, severity, message) of every KS007 finding."""
    target = tmp_path / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source + "\n", encoding="utf-8")
    result = script.scan_path(tmp_path)
    assert not result.skipped
    return [(f.line, f.severity, f.message) for f in result.findings if f.rule == "KS007"]


@pytest.mark.parametrize(
    "source, severity",
    [
        (f"{HASHLIB}hashlib.pbkdf2_hmac('sha256', p, s, 1000)", "high"),
        (f"{HASHLIB}hashlib.pbkdf2_hmac('sha256', p, s, 100_000)", "medium"),
        (f"{HASHLIB}hashlib.pbkdf2_hmac('sha256', p, s, 100 * 1000)", "medium"),
        (f"{HASHLIB}hashlib.pbkdf2_hmac('sha256', p, s, 310000)", "low"),
        (f"{HASHLIB}hashlib.pbkdf2_hmac('sha1', p, s, 600000)", "low"),
        (f"{HASHLIB}hashlib.pbkdf2_hmac(hash_name='sha512', password=p, salt=s, iterations=20000)", "medium"),
        (f"{HASHLIB}N = 1000\ndef f(p, s, n=N):\n    return hashlib.pbkdf2_hmac('sha256', p, s, n)", "high"),
        (f"{HASHLIB}class A:\n    n = 1000\n    def f(self):\n        hashlib.pbkdf2_hmac('sha256', p, s, self.n)", "high"),
        (f"{HASHLIB}class B:\n    rounds = 600000\nclass A:\n    rounds = 1000\n    def f(self, p, s):\n        return hashlib.pbkdf2_hmac('sha256', p, s, self.rounds)\n", "high"),
        (f"{HASHLIB}class A:\n    def f(self, p, s):\n        return hashlib.pbkdf2_hmac('sha256', p, s, self.rounds)\n    def g(self):\n        self.rounds = 1000", "high"),
        (f"{HASHLIB}class Config:\n    ROUNDS = 1000\nhashlib.pbkdf2_hmac('sha256', p, s, Config.ROUNDS)", "high"),
        (f"{HASHLIB}from codecs import encode\nhashlib.pbkdf2_hmac('sha256', p, encode(os.urandom(16), 'hex'), 1000)", "high"),
        (f"{HASHLIB}hashlib.scrypt(p, salt=s, n=2**14, r=8, p=1)", "low"),
        (f"{HASHLIB}hashlib.scrypt(p, salt=s, n=1 << 12, r=8, p=1)", "medium"),
        (f"{HASHLIB}hashlib.scrypt(p, salt=s, n=1024, r=8, p=1)", "high"),
        (f"{CRYPTOGRAPHY}PBKDF2HMAC(hashes.SHA256(), 32, s, 100000)", "medium"),
        (f"{CRYPTOGRAPHY}PBKDF2HMAC(algorithm=hashes.SHA1(), length=32, salt=s, iterations=1000)", "high"),
        (f"{CRYPTOGRAPHY}Scrypt(salt=s, length=32, n=2**12, r=8, p=1)", "medium"),
        (f"{CRYPTOGRAPHY}Argon2id(salt=s, length=32, iterations=1, lanes=4, memory_cost=8192)", "low"),
        (f"{KDF}PBKDF2(p, s, 32)", "high"),
        (f"{KDF}PBKDF2(p, s, 32, count=100000, hmac_hash_module=SHA512)", "low"),
        (f"{KDF}scrypt(p, s, 32, N=2**12, r=8, p=1)", "medium"),
        (f"{KDF}bcrypt(p, 6)", "medium"),
        ("import bcrypt\nbcrypt.hashpw(p, bcrypt.gensalt(rounds=6))", "medium"),
        ("import bcrypt\nbcrypt.gensalt(4)", "high"),
        ("from argon2 import PasswordHasher\nph = PasswordHasher(memory_cost=1024, time_cost=1)", "medium"),
        ("from passlib.hash import pbkdf2_sha256\npbkdf2_sha256.using(rounds=8000).hash(p)", "high"),
        ("from passlib.hash import bcrypt\nbcrypt.using(rounds=8).hash(p)", "low"),
        ("from werkzeug.security import generate_password_hash as g\ng(p, method='pbkdf2:sha256:1000')", "high"),
        ("from werkzeug.security import generate_password_hash as g\ng(p, 'scrypt:4096:8:1')", "medium"),
    ],
)
def test_python_low_costs_are_flagged(tmp_path, source, severity):
    assert [(s, "salt" in m) for _, s, m in found(py, "app.py", source, tmp_path)] == [(severity, False)]


@pytest.mark.parametrize(
    "source",
    [
        f"{HASHLIB}hashlib.pbkdf2_hmac('sha256', p, s, 600_000)",
        f"{HASHLIB}hashlib.pbkdf2_hmac('sha512', p, s, 220_000)",
        f"{HASHLIB}hashlib.pbkdf2_hmac('sha256', p, os.urandom(16), 600_000)",
        f"{HASHLIB}def f(p, s, n):\n    return hashlib.pbkdf2_hmac('sha256', p, s, n)\nn = 1000",
        f"{HASHLIB}hashlib.pbkdf2_hmac('sha256', p, s, int(os.environ['ROUNDS']))",
        f"{HASHLIB}n = 1000\nn, item = 600000, 1\nhashlib.pbkdf2_hmac('sha256', p, s, n)",
        f"{HASHLIB}n = 1000\nfor n, item in pairs:\n    hashlib.pbkdf2_hmac('sha256', p, s, n)",
        f"{HASHLIB}n = 1000\nn *= 600\nhashlib.pbkdf2_hmac('sha256', p, s, n)",
        f"{HASHLIB}class A:\n    rounds = 1000\nclass B:\n    def f(self, p, s):\n        return hashlib.pbkdf2_hmac('sha256', p, s, self.rounds)\n",
        f"{HASHLIB}class A:\n    def g(self):\n        self.rounds = 1000\nclass B:\n    def f(self, p, s):\n        return hashlib.pbkdf2_hmac('sha256', p, s, self.rounds)\n",
        f"{HASHLIB}class Other:\n    rounds = 1000\nhashlib.pbkdf2_hmac('sha256', p, s, config.rounds)",
        f"{HASHLIB}class Other:\n    rounds = 1000\ndef f(rounds):\n    hashlib.pbkdf2_hmac('sha256', p, s, rounds)",
        "from werkzeug.security import generate_password_hash as g\ng(p, method='pbkdf2:sha256:\u00b2')",
        "from werkzeug.security import generate_password_hash as g\ng(p, method='scrypt:\u00b2:8:1')",
        "from werkzeug.security import generate_password_hash as g\ng(p, method='pbkdf2:sha256:" + "9" * 40 + "')",
        f"{HASHLIB}hashlib.scrypt(p, salt=s, n=2**17, r=8, p=1)",
        f"{HASHLIB}hashlib.scrypt(p, salt=s, n=2**14, r=8, p=5)",
        f"{HASHLIB}hashlib.scrypt(p, **options)",
        f"{CRYPTOGRAPHY}Argon2id(salt=s, length=32, iterations=2, lanes=1, memory_cost=19456)",
        f"{KDF}PBKDF2(p, s, 64, count=1000000, hmac_hash_module=SHA512)",
        "import bcrypt\nbcrypt.gensalt()\nbcrypt.gensalt(12)",
        "from argon2 import PasswordHasher\nPasswordHasher()\nPasswordHasher(time_cost=4)",
        "from werkzeug.security import generate_password_hash as g\ng(p)\ng(p, method='pbkdf2:sha256')",
        "def pbkdf2_hmac(*args):\n    pass\npbkdf2_hmac('sha256', p, s, 1)",
    ],
)
def test_python_good_or_unknown_costs_are_not_flagged(tmp_path, source):
    assert found(py, "app.py", source, tmp_path) == []


@pytest.mark.parametrize(
    "salt, severity",
    [("b'salt'", "medium"), ("'salt'.encode()", "medium"), ("bytes.fromhex('00ff')", "medium"), ("os.urandom(8)", "low")],
)
def test_python_weak_salts_are_flagged(tmp_path, salt, severity):
    call = "hashlib.pbkdf2_hmac('sha256', p, {}, 600_000)"
    for source in (call.format(salt), f"SALT = {salt}\n{call.format('SALT')}"):
        assert [(s, "salt" in m) for _, s, m in found(py, "app.py", HASHLIB + source, tmp_path)] == [(severity, True)]


@pytest.mark.parametrize(
    "script, filename, source",
    [
        (py, "app.py", f"{HASHLIB}hashlib.pbkdf2_hmac('sha256', p, b'salt', 1000)"),
        (js, "app.js", "\nconst k = pbkdf2Sync(p, 'salt', 1000, 32, 'sha256');"),
    ],
)
def test_two_problems_in_one_call_are_one_finding(tmp_path, script, filename, source):
    [(line, severity, message)] = found(script, filename, source, tmp_path)
    assert (line, severity) == (2, "high")
    assert "needs 600,000" in message and "; also, the salt is written in the code" in message


@pytest.mark.parametrize(
    "source, severity",
    [
        ("const h = crypto.pbkdf2Sync(p, s, 1000, 64, 'sha512');", "high"),
        ("pbkdf2(p, s, 10000, 64, 'sha512', cb);", "medium"),
        ("pbkdf2(p, s, 1e5, 64, 'sha512', cb);", "low"),
        ("const ROUNDS = 100_000\nconst k = await pbkdf2Async(p, s, ROUNDS, 32, 'sha256')", "medium"),
        ("const f = (p, s, n = 1000) => pbkdf2Sync(p, s, n, 32, 'sha256');", "high"),
        ("const k = scryptSync(p, s, 64);", "low"),
        ("scrypt(p, s, 64, (err, key) => {});", "low"),
        ("const o = { N: 2 ** 12 };\nscrypt(p, s, 64, o, cb);", "medium"),
        ("const k = await scrypt(p, s, 1024, 8, 1, 32);", "high"),
        ("const k = pbkdf2Sync(p, s, 1 << 32, 32, 'sha256');", "high"),
        ("const o = { N: 1024, r: 8, p: 1, dkLen: 32 };\nconst k = scrypt(p, s, o);", "high"),
        ("const o = { c: 1000, dkLen: 32 };\nconst k = pbkdf2(sha256, p, s, o);", "high"),
        ("const k = CryptoJS.PBKDF2(p, s, { iterations: 310000 });", "low"),
        ("const k = scryptSync(p, s, length);", "low"),
        ("const rounds = 4;\nif (rounds) { bcrypt.hash(p, rounds); }", "high"),
        ("function done(err, key) {}\nscrypt(p, s, 64, done);", "low"),
        ("const done = (err, key) => {};\nscrypt(p, s, 64, done);", "low"),
        ("const k = pbkdf2Sync(p, s, 1000, 32);", "high"),
        ("const k = scrypt(p, s, { N: 2 ** 14, r: 8, p: 1, dkLen: 32 });", "low"),
        ("const k = pbkdf2(sha256, p, s, { c: 100000, dkLen: 32 });", "medium"),
        ("const h = await bcrypt.hash(password, 8);", "low"),
        ("const saltRounds = 5;\nconst h = bcrypt.hashSync(password, saltRounds);", "medium"),
        ("const s = await bcrypt.genSalt(4);", "high"),
        ("const rounds = 4;\nif (rounds <= 3 || rounds >= 9 || rounds == 5) {}\nbcrypt.hash(p, rounds);", "high"),
        ("const k = CryptoJS.PBKDF2(p, s, { keySize: 256 / 32 });", "high"),
        ("const k = CryptoJS.PBKDF2(p, s, { keySize: 256 / 32, iterations: 1000 });", "high"),
        ("const h = await argon2.hash(p, { memoryCost: 1024, timeCost: 2 });", "medium"),
        ("subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, k);", "medium"),
        ("subtle.deriveBits({\n  name: 'PBKDF2',\n  salt,\n  iterations: 1000,\n  hash: { name: 'SHA-256' },\n}, k, 256);", "high"),
    ],
)
def test_js_low_costs_are_flagged(tmp_path, source, severity):
    assert [(s, "salt" in m) for _, s, m in found(js, "app.ts", source, tmp_path)] == [(severity, False)]


@pytest.mark.parametrize(
    "source",
    [
        "pbkdf2Sync(p, s, 600_000, 32, 'sha256');\npbkdf2Sync(p, s, 6e5, 32, 'sha256');",
        "pbkdf2Sync(p, s, 220000, 64, 'sha512');",
        "pbkdf2Sync(p, s, config.rounds, 64, 'sha512');\npbkdf2Sync(p, s, Number(process.env.ROUNDS), 64, 'sha512');",
        "scryptSync(p, randomBytes(16), 64, { N: 2 ** 17, r: 8, p: 1, maxmem: 2 ** 28 });",
        "scryptSync(p, s, 64, { cost: 16384, blockSize: 8, parallelization: 5 });",
        "scrypt(p, s, 64, options, cb);\nscryptSync(p, s, 64, { ...options });",
        "bcrypt.hash(password, 10);\nbcrypt.hash(password, salt);\nbcrypt.genSalt();",
        "let rounds = 4;\nrounds = 12;\nbcrypt.hash(password, rounds);",
        "let rounds = 4;\nrounds += 8;\nbcrypt.hash(password, rounds);",
        "let rounds = 9;\nrounds++;\nbcrypt.hash(password, rounds);\nlet n = 9;\n++n;\nbcrypt.hash(password, n);",
        "const o = { cost: { N: 1024 } };\nconst n = 4;\no.cost.N = n;\nscryptSync(p, s, 64, o);",
        "const f = (rounds) => { bcrypt.hash(p, rounds); };\nconst rounds = 4;",
        "const args = [p, s];\npbkdf2Sync(...args, 600000, 32, 'sha256');\nbcrypt.hash(...args, 4);",
        "pbkdf2(sha256, 'password', salt, options);\nscrypt(p, s, 64, unknown);",
        "const o = { N: 1024 };\no.N = 131072;\nscryptSync(p, s, 64, o);",
        "const o = { N: 131072, r: 8, p: 1, dkLen: 32 };\nscrypt(p, s, o);\nscrypt(p, s, unknown);",
        "pbkdf2Sync(p, 'prefix' + randomBytes(16).toString('hex'), 600_000, 32, 'sha256');",
        "CryptoJS.PBKDF2(p, s, { iterations: 310000, hasher: chosen });",
        "CryptoJS.PBKDF2(p, s, { iterations: 600000, hasher: CryptoJS.algo.SHA256 });",
        "argon2.hash(p);\nargon2.hash(p, { type: argon2.argon2id });\nargon2.hash(p, { memoryCost: 2 ** 16, timeCost: 3 });",
        "subtle.importKey('raw', k, { name: 'PBKDF2' }, false, ['deriveKey']);",
        "function pbkdf2(p, s, n) { return p; }",
        "// bcrypt.hash(password, 4)",
    ],
)
def test_js_good_or_unknown_costs_are_not_flagged(tmp_path, source):
    assert found(js, "app.ts", source, tmp_path) == []


@pytest.mark.parametrize(
    "salt, severity",
    [("'salt'", "medium"), ("Buffer.from('salt')", "medium"), ("new TextEncoder().encode('salt')", "medium"), ("randomBytes(8)", "low")],
)
def test_js_weak_salts_are_flagged(tmp_path, salt, severity):
    call = "pbkdf2Sync(p, {}, 600_000, 32, 'sha256');"
    for source in (call.format(salt), f"const SALT = {salt};\n{call.format('SALT')}"):
        assert [(s, "salt" in m) for _, s, m in found(js, "app.js", source, tmp_path)] == [(severity, True)]


@pytest.mark.parametrize(
    "source, severity",
    [
        ("argon2.hash(p, { salt: Buffer.from('0123456789abcdef') });", "medium"),
        ("argon2.hash(p, { salt: randomBytes(8), memoryCost: 65536, timeCost: 3 });", "low"),
        ("bcrypt.hash(p, '$2b$10$abcdefghijklmnopqrstuu');", "medium"),
        ("scryptSync(p, Buffer.from('00ff', 'hex'), 64, { N: 2 ** 17 });", "medium"),
        ("scryptSync(p, randomBytes(8).toString('hex'), 64, { N: 2 ** 17 });", "low"),
    ],
)
def test_js_salts_in_other_places_are_flagged(tmp_path, source, severity):
    assert [(s, "salt" in m) for _, s, m in found(js, "app.js", source, tmp_path)] == [(severity, True)]


@pytest.mark.parametrize(
    "script, filename, source",
    [(py, "tests/conftest.py", "import bcrypt\nbcrypt.gensalt(4)"), (js, "app.spec.ts", "bcrypt.hash(p, 4);")],
)
def test_test_files_are_left_out(tmp_path, script, filename, source):
    assert found(script, filename, source, tmp_path) == []


HOSTILE = {
    "open calls": "scrypt(" * 60_000,
    "many calls": "scrypt(p, s, 64);\n" * 20_000,
    "many names": "\n".join(f"const a{i} = b{i}; scrypt(p, a{i}, a{i});" for i in range(8_000)),
    "open values": "scrypt; " + "a = (" * 80_000,
    "open objects": "scrypt; {name: 'PBKDF2', " * 16_000,
    "long chain": "scrypt;\n" + "a . " * 100_000 + "a;",
    "long index chain": "scrypt;\n" + "a [0] " * 70_000 + "a;",
    "long number": "bcrypt.hash(p, " + "9" * 400_000 + ")",
}


@pytest.mark.parametrize("kind", HOSTILE)
def test_js_hostile_files_stay_fast(kind):
    started = time.perf_counter()
    list(js.ks007_weak_kdf("a.js", "javascript", HOSTILE[kind]))
    assert time.perf_counter() - started < MAX_SECONDS


def test_python_huge_numbers_are_not_worked_out():
    source = "import bcrypt\nbcrypt.gensalt(9**9**9**9)\nbcrypt.gensalt(1 << 99999999)\nbcrypt.gensalt(-1)\n"
    started = time.perf_counter()
    assert list(py.ks007_weak_kdf("a.py", "python", source)) == []
    assert time.perf_counter() - started < MAX_SECONDS
