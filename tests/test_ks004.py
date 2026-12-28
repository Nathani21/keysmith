"""KS004: an IV or nonce that is fixed, taken from the key, or made once and reused."""

import time

import pytest

import scan_js_3 as js
import scan_python_4 as py
from speed import MAX_SECONDS

AES = "import os\nfrom Crypto.Cipher import AES\n"
MODES = "import os\nfrom cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
GCM = "import os\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
KINDS = {"always": "fixed", "taken": "key", "made": "reused"}


def found(script, filename, source, tmp_path):
    """(line, fixed / key / reused) of every KS004 finding."""
    (tmp_path / filename).write_text(source + "\n", encoding="utf-8")
    findings = script.scan_path(tmp_path, rules=[script.ks004_repeated_iv]).findings
    assert {(f.rule, f.severity) for f in findings} <= {("KS004", "high")}
    return [(f.line, next(kind for word, kind in KINDS.items() if word in f.message.split(";")[0])) for f in findings]


@pytest.mark.parametrize(
    "source, expected",
    [
        (AES + "c = AES.new(key, AES.MODE_CBC, b'1234567890123456')", (3, "fixed")),
        (AES + "iv = b'\\0' * 16\nc = AES.new(key, AES.MODE_CBC, iv)", (3, "fixed")),
        (AES + "IV = bytes.fromhex('00' * 16)\ndef enc(d):\n    return AES.new(key, AES.MODE_CBC, iv=IV)", (3, "fixed")),
        (AES + "iv = b'\\0' * AES.block_size\nc = AES.new(key, AES.MODE_CBC, iv)", (3, "fixed")),
        (AES + "SIZE = 12\nc = AES.new(key, AES.MODE_GCM, nonce=bytes(SIZE))", (4, "fixed")),
        (AES + "iv = 'my secret iv 123'.encode('utf-8')\nc = AES.new(key, AES.MODE_CBC, iv)", (3, "fixed")),
        (AES + "def enc(d, iv=b'0' * 16):\n    return AES.new(key, AES.MODE_CBC, iv)", (3, "fixed")),
        (AES + "class A:\n    iv = b'0' * 16\n    def enc(self):\n        return AES.new(k, AES.MODE_CBC, self.iv)", (4, "fixed")),
        (
            AES + "class A:\n    def __init__(self):\n        self.iv = bytes(16)\n"
            "    def enc(self):\n        return AES.new(k, AES.MODE_CBC, self.iv)",
            (5, "fixed"),
        ),
        (AES + "c = AES.new(key, AES.MODE_CBC, key[:16])", (3, "key")),
        (AES + "iv = secret_key[:16]\nc = AES.new(secret_key, AES.MODE_CBC, iv)", (3, "key")),
        (AES + "iv = os.urandom(16)\ndef enc(d):\n    return AES.new(key, AES.MODE_CBC, iv).encrypt(d)", (3, "reused")),
        (MODES + "c = Cipher(algorithms.AES(k), modes.CBC(b'0' * 16))", (3, "fixed")),
        (MODES + "c = Cipher(algorithms.AES(k), modes.GCM(initialization_vector=bytes(12)))", (3, "fixed")),
        (GCM + "ct = AESGCM(key).encrypt(b'0' * 12, data, None)", (3, "fixed")),
        (GCM + "gcm = AESGCM(key)\nNONCE = b'unique nonce'\nct = gcm.encrypt(NONCE, data, None)", (4, "fixed")),
        (GCM + "nonce = os.urandom(12)\ndef enc(d):\n    return AESGCM(key).encrypt(nonce, d, None)", (3, "reused")),
    ],
)
def test_python_repeated_ivs_are_flagged(tmp_path, source, expected):
    assert found(py, "crypt.py", source, tmp_path) == [expected]


@pytest.mark.parametrize(
    "source",
    [
        AES + "def enc(d):\n    iv = os.urandom(16)\n    return iv + AES.new(key, AES.MODE_CBC, iv).encrypt(d)",
        AES + "def dec(blob):\n    return AES.new(key, AES.MODE_CBC, blob[:16]).decrypt(blob[16:])",
        AES + "def dec(d, iv):\n    return AES.new(key, AES.MODE_CBC, iv).decrypt(d)",
        AES + "iv = b'0' * 16\ndef dec(d, iv):\n    return AES.new(key, AES.MODE_CBC, iv).decrypt(d)",
        AES + "def enc(d, iv=None):\n    iv = iv or os.urandom(16)\n    return AES.new(key, AES.MODE_CBC, iv)",
        AES + "iv = os.urandom(16)\nc = AES.new(key, AES.MODE_CBC, iv)",
        AES + "c = AES.new(key, AES.MODE_GCM)",
        AES + "key, iv = key_iv[:32], key_iv[32:]\nc = AES.new(key, AES.MODE_CBC, iv)",
        AES + "iv = bytes(16)\niv = os.urandom(16)\nc = AES.new(key, AES.MODE_CBC, iv)",
        AES + "iv = bytearray(16)\nfor i in range(16):\n    iv = fill(iv)\nc = AES.new(key, AES.MODE_CBC, iv)",
        GCM + "nonce = os.urandom(12)\nct = AESGCM(key).encrypt(nonce, data, None)",
        "from cryptography.fernet import Fernet\nct = Fernet(key).encrypt(b'fixed text')",
        AES + "# AES.new(key, AES.MODE_CBC, b'0' * 16)\niv = b'0' * 16",
        "class AES:\n    pass\nc = AES.new(key, 2, b'0' * 16)  # not Crypto",
    ],
)
def test_python_safe_code_is_not_flagged(tmp_path, source):
    assert found(py, "safe.py", source, tmp_path) == []


@pytest.mark.parametrize(
    "source, expected",
    [
        ("const c = crypto.createCipheriv('aes-256-cbc', key, Buffer.alloc(16, 0));", (1, "fixed")),
        ("const iv = Buffer.alloc(16);\nconst c = createCipheriv(alg, key, iv);", (1, "fixed")),
        ("const IV = '1234567890123456';\nconst c = createCipheriv(alg, key, IV);", (1, "fixed")),
        ("const iv: Buffer = Buffer.from('00ff00ff', 'hex');\ncreateCipheriv(alg, key, iv);", (1, "fixed")),
        ("const iv = Buffer.from([1, 2, 0x03]);\ncreateCipheriv(alg, key, iv);", (1, "fixed")),
        ("class A {\n  private iv = 'abcdefghijklmnop';\n  enc() { return createCipheriv(a, k, this.iv) }\n}", (2, "fixed")),
        ("await crypto.subtle.encrypt({ name: 'AES-GCM', iv: new Uint8Array(12) }, key, data);", (1, "fixed")),
        ("const iv = new Uint8Array(IV_LENGTH);\nawait crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, d);", (1, "fixed")),
        ("const iv = CryptoJS.enc.Utf8.parse('1234567812345678');\nCryptoJS.AES.encrypt(m, key, { iv });", (1, "fixed")),
        ("CryptoJS.AES.encrypt(m, key, { iv: CryptoJS.enc.Hex.parse('0000'), mode: m });", (1, "fixed")),
        ("const c = createCipheriv(alg, key, key.slice(0, 16));", (1, "key")),
        ("const c = createCipheriv(alg, key, key);", (1, "key")),
        ("const iv = this.secretKey.substring(0, 16);\ncreateCipheriv(alg, k, iv);", (1, "key")),
        (
            "const iv = crypto.randomBytes(16);\nfunction encrypt(t) {\n  const c = createCipheriv(a, k, iv);\n}\n"
            "function decrypt(t, iv) { return createDecipheriv(a, k, iv); }",
            (1, "reused"),
        ),
        (
            "const iv = crypto.getRandomValues(new Uint8Array(12));\n"
            "export const enc = async (d) => {\n  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, d);\n};",
            (1, "reused"),
        ),
    ],
)
def test_js_repeated_ivs_are_flagged(tmp_path, source, expected):
    assert found(js, "crypt.ts", source, tmp_path) == [expected]


@pytest.mark.parametrize(
    "source",
    [
        "function enc(t) {\n  const iv = crypto.randomBytes(16);\n  return createCipheriv(alg, key, iv);\n}",
        "const iv = new Uint8Array(12);\ncrypto.getRandomValues(iv);\ncrypto.subtle.encrypt({ name, iv }, key, d);",
        "const iv = Buffer.alloc(16);\ncrypto.randomFillSync(iv);\ncreateCipheriv(alg, key, iv);",
        "const nonce = Buffer.alloc(12);\nnonce.writeUInt32BE(counter, 8);\ncreateCipheriv(alg, key, nonce);",
        "let iv = Buffer.alloc(16);\niv = data.subarray(0, 16);\ncreateDecipheriv(alg, key, iv);",
        "let iv = '';\ncreateCipheriv(alg, key, iv);",
        "const iv = Buffer.from(parts[0], 'hex');\ncreateDecipheriv(alg, key, iv);",
        "const iv = blob.slice(0, 16);\ncreateDecipheriv(alg, key, iv);",
        "const iv = keyIv.slice(32, 48);\ncreateCipheriv(alg, key, iv);",
        "const iv = crypto.randomBytes(16);\nconst c = createCipheriv(alg, key, iv);",
        "const iv = randomBytes(16);\nfunction dec(t, iv) { return createDecipheriv(alg, key, iv); }",
        "const iv = new Uint8Array(ivBuffer);\ncreateDecipheriv(alg, key, iv);",
        "// const iv = Buffer.alloc(16);\ncreateCipheriv(alg, key, iv);",
        "const ivLength = '16 bytes long';\ncreateCipheriv(alg, key, iv);",
        "const iv = 'abcdefghijklmnop';  // roman numeral, no ciphers here",
        "createCipheriv(alg, deriveKey(a, b), getIv(c));",
    ],
)
def test_js_safe_code_is_not_flagged(tmp_path, source):
    assert found(js, "safe.ts", source, tmp_path) == []


@pytest.mark.parametrize(
    "piece, times, after",
    [
        ("const iv = Buffer.alloc(16); createCipheriv(a, k, iv);\n", 10_000, ""),
        ("function f(a) { const iv = randomBytes(16); createCipheriv(a, k, iv); }\n", 4_000, ""),
        ("createCipheriv(", 8_000, ""),
        ("iv: ", 100_000, "createCipheriv"),
    ],
    ids=["many fixed", "many safe", "unclosed calls", "many keys"],
)
def test_js_large_files_stay_fast(piece, times, after):
    source = piece * times + after
    started = time.perf_counter()
    count = sum(1 for _ in js.ks004_repeated_iv("a.js", "javascript", source))
    assert count == (times if "alloc" in piece else 0)
    assert time.perf_counter() - started < MAX_SECONDS


def test_python_large_files_stay_fast():
    source = AES + "iv = b'0' * 16\n" + "def f(d):\n    return AES.new(key, AES.MODE_CBC, iv)\n" * 5_000
    started = time.perf_counter()
    assert len(list(py.ks004_repeated_iv("a.py", "python", source))) == 1
    assert time.perf_counter() - started < MAX_SECONDS


# --- Review follow-ups (PR #11) ------------------------------------------------------


@pytest.mark.parametrize(
    "source, expected",
    [
        (
            AES + "class A:\n    def enc(self, k):\n        self.iv = bytes(16)\n        return AES.new(k, 2, self.iv)\n"
            "class B:\n    def __init__(self, iv):\n        self.iv = iv",
            (5, "fixed"),
        ),
        (
            AES + "iv = bytes(16)\nold = iv\ndef enc(d):\n    iv = os.urandom(16)\n    return AES.new(k, 2, old)",
            (4, "fixed"),
        ),
        (GCM + "gcm: AESGCM = AESGCM(key)\nct = gcm.encrypt(bytes(12), data, None)", (4, "fixed")),
        (AES + "def enc(d, iv=os.urandom(16)):\n    return AES.new(k, 2, iv).encrypt(d)", (3, "reused")),
        (AES + "def enc(d, *, iv=os.urandom(16)):\n    return AES.new(k, 2, iv).encrypt(d)", (3, "reused")),
    ],
)
def test_python_review_forms_are_flagged(tmp_path, source, expected):
    assert found(py, "crypt.py", source, tmp_path) == [expected]


@pytest.mark.parametrize(
    "source",
    [
        GCM + "gcm: AESGCM = AESGCM(key)\nct = gcm.encrypt(os.urandom(12), data, None)",
        AES + "iv = iv2\niv2 = iv\nc = AES.new(k, 2, iv)",
        AES + "class A:\n    iv = bytes(16)\nclass B:\n    def enc(self):\n        return AES.new(k, 2, self.iv)",
    ],
)
def test_python_review_look_alikes_are_not_flagged(tmp_path, source):
    assert found(py, "safe.py", source, tmp_path) == []


def test_python_shared_values_are_worked_out_once():
    source = AES + "iv0 = b'0123456789abcdef'\n"
    source += "".join(f"iv{i} = ({f'iv{i - 1}, ' * 20})[0]\n" for i in range(1, 9))
    started = time.perf_counter()
    assert len(list(py.ks004_repeated_iv("a.py", "python", source + "c = AES.new(k, 2, iv8)\n"))) == 1
    assert time.perf_counter() - started < MAX_SECONDS


@pytest.mark.parametrize(
    "source, expected",
    [
        (
            "function good(d) {\n  const iv = Buffer.alloc(16);\n  randomFillSync(iv);\n"
            "  return createCipheriv(a, k, iv);\n}\n"
            "function bad(d) {\n  const iv = Buffer.alloc(16);\n  return createCipheriv(a, k, iv);\n}",
            (7, "fixed"),
        ),
        ("const initialisationVector = Buffer.alloc(16);\ncreateCipheriv(a, k, initialisationVector);", (1, "fixed")),
        ("import AES from 'crypto-js/aes';\nconst iv = Buffer.alloc(16);\nAES.encrypt(d, k, { iv });", (2, "fixed")),
        ("const iv = crypto.randomBytes(16);\nconst enc = data => createCipheriv(a, k, iv).update(data);", (1, "reused")),
        (
            "const iv = randomBytes(12);\nconst enc = (d) =>\n  crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, d);",
            (1, "reused"),
        ),
        (
            "const iv = randomBytes(16);\nclass A {\n  dec(d, iv) { return createDecipheriv(a, k, iv); }\n"
            "  enc(d) { return createCipheriv(a, k, iv); }\n}",
            (1, "reused"),
        ),
    ],
)
def test_js_review_forms_are_flagged(tmp_path, source, expected):
    assert found(js, "crypt.ts", source, tmp_path) == [expected]


@pytest.mark.parametrize(
    "source",
    [
        "// createCipheriv is not used here\nconst iv = Buffer.alloc(16);",
        "const iv = crypto.getRandomValues(new Uint8Array(12));\ncrypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, d);",
        "const iv = randomBytes(16);\nif (ready(a)) {\n  createCipheriv(a, k, iv);\n}",
        "const iv = randomBytes(16);\nconst dec = (d, iv) => createCipheriv(a, k, iv);",
        "const iv = randomBytes(16);\nconst log = (x) => print(x)\ncrypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, d)",
        "let iv;\nif (old) { iv = Buffer.alloc(16); } else { iv = randomBytes(16); }\ncreateCipheriv(a, k, iv);",
    ],
)
def test_js_review_look_alikes_are_not_flagged(tmp_path, source):
    assert found(js, "safe.ts", source, tmp_path) == []


def test_long_alias_chain_does_not_hide_other_findings(tmp_path):
    chain = "\n".join(f"iv{i + 1} = iv{i}" for i in range(2000))
    source = AES + f"iv0 = bytes(16)\n{chain}\na = AES.new(key, 2, iv2000)\nb = AES.new(key, 2, bytes(16))"
    (tmp_path / "chain.py").write_text(source, encoding="utf-8")
    result = py.scan_path(tmp_path, rules=[py.ks004_repeated_iv])
    assert not result.skipped
    assert [f.line for f in result.findings] == [2005]
