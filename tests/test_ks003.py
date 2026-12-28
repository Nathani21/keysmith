"""KS003: ECB mode, broken ciphers (DES, RC4, RC2) and outdated ones (3DES, Blowfish, CAST5, IDEA)."""

import time

import pytest

import scan_js as js
import scan_python_3 as py
from speed import MAX_SECONDS

CRYPTOGRAPHY = "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"


def found(script, filename, source, tmp_path):
    """(line, first words of the message, severity) of every KS003 finding."""
    (tmp_path / filename).write_text(source + "\n", encoding="utf-8")
    rule = script.ks003_weak_ciphers
    findings = script.scan_path(tmp_path, rules=[rule]).findings
    assert {f.rule for f in findings} <= {"KS003"}
    return [(f.line, f.message.split()[0], f.severity) for f in findings]


@pytest.mark.parametrize(
    "source, expected",
    [
        ("from Crypto.Cipher import AES\nc = AES.new(key, AES.MODE_ECB)", (2, "ECB", "high")),
        ("from Cryptodome.Cipher import AES as A\nc = A.new(key, mode=A.MODE_ECB)", (2, "ECB", "high")),
        ("import Crypto.Cipher.AES\nmode = Crypto.Cipher.AES.MODE_ECB", (2, "ECB", "high")),
        ("from Crypto.Cipher import AES\nc = AES.new(key)", (2, "AES.new()", "high")),
        ("from Crypto.Cipher import DES\nc = DES.new(key, DES.MODE_ECB)", (2, "DES", "high")),
        ("from Crypto.Cipher import DES3\nc = DES3.new(key, DES3.MODE_CBC, iv)", (2, "3DES", "medium")),
        ("from Crypto.Cipher import ARC4\nc = ARC4.new(key)", (2, "RC4", "high")),
        ("from Crypto.Cipher import Blowfish\nc = Blowfish.new(key, 2, iv)", (2, "Blowfish", "medium")),
        (CRYPTOGRAPHY + "c = Cipher(algorithms.AES(key), modes.ECB())", (2, "ECB", "high")),
        (CRYPTOGRAPHY + "c = Cipher(algorithms.TripleDES(key), modes.CBC(iv))", (2, "3DES", "medium")),
        (CRYPTOGRAPHY + "c = Cipher(algorithms.TripleDES(key), modes.ECB())", (2, "ECB", "high")),
        (CRYPTOGRAPHY + "c = Cipher(algorithms.ARC4(key), mode=None)", (2, "RC4", "high")),
        ("from cryptography.hazmat.primitives.ciphers.modes import ECB\nc = Cipher(a, ECB())", (2, "ECB", "high")),
        (
            "from cryptography.hazmat.decrepit.ciphers.algorithms import Blowfish\nc = Cipher(Blowfish(key), m)",
            (2, "Blowfish", "medium"),
        ),
        ("import pyDes\nd = pyDes.des('DESCRYPT', pyDes.CBC, iv)", (2, "DES", "high")),
    ],
)
def test_python_weak_ciphers_are_flagged(tmp_path, source, expected):
    assert found(py, "crypt.py", source, tmp_path) == [expected]


@pytest.mark.parametrize(
    "source",
    [
        "from Crypto.Cipher import AES\nc = AES.new(key, AES.MODE_GCM, nonce=n)",
        CRYPTOGRAPHY + "c = Cipher(algorithms.AES(key), modes.GCM(nonce))",
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nc = AESGCM(key)",
        "from Crypto.Cipher import AES\nif mode == AES.MODE_ECB:\n    raise ValueError",
        "from Crypto.Cipher import AES\n# AES.new(key, AES.MODE_ECB)\nx = 'AES.MODE_ECB'",
        "from shapes import DES, AES\nc = DES.new(key)\nd = AES.new(key)",
        "import cryptography\nfrom bank import ECB\nrate = ECB()",
        "from Crypto.Cipher import DES  # imported, never used",
        CRYPTOGRAPHY + "supported = [modes.CBC, modes.ECB]",
    ],
)
def test_python_safe_code_is_not_flagged(tmp_path, source):
    assert found(py, "safe.py", source, tmp_path) == []


@pytest.mark.parametrize(
    "source, expected",
    [
        ("const c = crypto.createCipheriv('aes-128-ecb', key, null);", (1, "ECB", "high")),
        ("const c = createDecipheriv(\"AES-256-ECB\", key, '');", (1, "ECB", "high")),
        ("const c = crypto.createCipheriv('des-ede3-cbc', key, iv);", (1, "3DES", "medium")),
        ("const c = crypto.createCipheriv('des-cbc', key, iv);", (1, "DES", "high")),
        ("const c = crypto.createCipheriv('rc4', key, '');", (1, "RC4", "high")),
        ("const c = crypto.createCipheriv(`bf-cbc`, key, iv);", (1, "Blowfish", "medium")),
        ("const ALGO = 'aes-256-ecb';\nconst c = createCipheriv(ALGO, key, null);", (1, "ECB", "high")),
        ("const c = crypto.createCipher('aes-256-cbc', password);", (1, "createCipher()", "high")),
        ("const c = crypto.createDecipher(algo, password);", (1, "createDecipher()", "high")),
        ("const c = crypto.createCipher('des', password);", (1, "DES", "high")),
        ("const c = forge.cipher.createCipher('3DES-CBC', key);", (1, "3DES", "medium")),
        ("CryptoJS.AES.encrypt(m, key, { mode: CryptoJS.mode.ECB });", (1, "ECB", "high")),
        ("CryptoJS.DES.encrypt(m, key, { mode: CryptoJS.mode.ECB });", (1, "DES", "high")),
        ("import { TripleDES } from 'crypto-js';\nTripleDES.encrypt(m, k);", (2, "3DES", "medium")),
        ("const x = CryptoJS.RC4Drop.decrypt(c, key);", (1, "RC4", "high")),
    ],
)
def test_js_weak_ciphers_are_flagged(tmp_path, source, expected):
    assert found(js, "crypt.ts", source, tmp_path) == [expected]


@pytest.mark.parametrize(
    "source",
    [
        "const c = crypto.createCipheriv('aes-256-gcm', key, iv);",
        "const c = forge.cipher.createCipher('AES-GCM', key);",
        "// crypto.createCipheriv('aes-128-ecb', key, null)\ncreateCipheriv(a, key, iv);",
        "if (algo === 'aes-128-ecb') throw new Error('no');\ncreateCipheriv(algo, key, iv);",
        "switch (a) { case 'des-cbc': throw e }\ncreateCipheriv(a, key, iv);",
        "const sizes = { 'aes-128-ecb': 16, 'des-cbc': 8 };\ncreateCipheriv(a, key, iv);",
        "log('use aes-128-ecb here'); createCipheriv(a, key, iv);",
        "const order = 'des';",
        "const s = \"CryptoJS.DES.encrypt(m, k)\";",
        "myDES.encrypt(m, k);",
        "CryptoJS.AES.encrypt(m, key);",
    ],
)
def test_js_safe_code_is_not_flagged(tmp_path, source):
    assert found(js, "safe.ts", source, tmp_path) == []


def test_js_large_files_stay_fast():
    source = "x = createCipheriv('aes-128-ecb', key);\n" * 20_000
    started = time.perf_counter()
    findings = sum(1 for _ in js.ks003_weak_ciphers("a.js", "javascript", source))
    elapsed = time.perf_counter() - started
    assert findings == 20_000
    assert elapsed < MAX_SECONDS


# --- Review follow-ups (PR #10) ------------------------------------------------------


@pytest.mark.parametrize(
    "source, expected",
    [
        ("from Crypto.Cipher import AES\nc = AES.new(key=k)", (2, "AES.new()", "high")),
        ("from Crypto.Cipher import DES\nok = DES.new(k, DES.MODE_CBC, iv).encrypt(x) == stored", (2, "DES", "high")),
        ("from Crypto.Cipher import AES\nok = AES.new(k, AES.MODE_ECB).encrypt(x) == stored", (2, "ECB", "high")),
        (CRYPTOGRAPHY + "c = (algorithms.TripleDES(k), algorithms.ARC4(k))", (2, "RC4", "high")),
        (CRYPTOGRAPHY + "c = (algorithms.ARC4(k), algorithms.TripleDES(k))", (2, "RC4", "high")),
    ],
)
def test_python_review_forms_are_flagged(tmp_path, source, expected):
    assert found(py, "crypt.py", source, tmp_path) == [expected]


@pytest.mark.parametrize(
    "source",
    [
        "from Crypto.Cipher import AES\nc = AES.new(key=k, mode=m)",
        "from Crypto.Cipher import AES\nc = AES.new(k, **options)",
        "from Crypto.Cipher import AES\nif mode in (AES.MODE_ECB, None):\n    raise ValueError",
    ],
)
def test_python_review_look_alikes_are_not_flagged(tmp_path, source):
    assert found(py, "safe.py", source, tmp_path) == []


@pytest.mark.parametrize(
    "source, expected",
    [
        ("const c = createCipheriv('des-ede3-ecb', key, null);", (1, "ECB", "high")),
        ("CryptoJS.TripleDES.encrypt(m, k, { mode: CryptoJS.mode.ECB });", (1, "ECB", "high")),
        ("const c = [createCipheriv('des-ede3-cbc', k, i), createCipheriv('rc4', k, '')];", (1, "RC4", "high")),
        ("const algos = ['aes-128-ecb'];\ncreateCipheriv(algos[0], key, null);", (1, "ECB", "high")),
        ("const BLOCK_CIPHER = 'des-cbc';\ncreateCipheriv(BLOCK_CIPHER, key, iv);", (1, "DES", "high")),
    ],
)
def test_js_review_forms_are_flagged(tmp_path, source, expected):
    assert found(js, "crypt.ts", source, tmp_path) == [expected]


@pytest.mark.parametrize(
    "source",
    [
        "const c = forge.cipher\n  .createCipher('AES-GCM', key);",
        "const DENY = ['rc4'];\ncreateCipheriv('aes-256-gcm', key, iv);",
        "const blockedCiphers: Set<string> = new Set(['bf-cbc', 'des']);\ncreateCipheriv('aes-256-gcm', key, iv);",
    ],
)
def test_js_review_look_alikes_are_not_flagged(tmp_path, source):
    assert found(js, "safe.ts", source, tmp_path) == []
