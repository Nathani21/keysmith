"""KS010: short RSA keys, old encryption padding, SHA-1 and MD5 signatures."""

import time

import pytest

import scan_js_9 as js
import scan_python_3 as py
from speed import MAX_SECONDS


def found(script, filename, source, tmp_path):
    """(line, severity) of every KS010 finding."""
    target = tmp_path / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source + "\n", encoding="utf-8")
    result = script.scan_path(tmp_path)
    assert not result.skipped
    return [(f.line, f.severity) for f in result.findings if f.rule == "KS010"]


@pytest.mark.parametrize(
    "source, line, severity",
    [
        ("from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\nrsa.generate_private_key(public_exponent=65537, key_size=1024)", 3, "high"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\nrsa.generate_private_key(65537, 512)", 3, "high"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\nrsa.generate_private_key(65537, key_size=1536)", 3, "medium"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\nBITS = 1024\nrsa.generate_private_key(65537, BITS)", 4, "high"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\nrsa.generate_private_key(65537, 2 ** 10)", 3, "high"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\nrsa.generate_private_key(65537, 128 * 8)", 3, "high"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\ndef make(bits=1024):\n    return rsa.generate_private_key(65537, bits)", 4, "high"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\npub.encrypt(m, padding.PKCS1v15())", 3, "medium"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\npriv.decrypt(c, padding=padding.PKCS1v15())", 3, "medium"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\nPAD = padding.PKCS1v15()\npub.encrypt(m, PAD)", 4, "medium"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\npriv.sign(m, padding.PKCS1v15(), hashes.SHA1())", 3, "medium"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\npub.verify(s, m, padding.PKCS1v15(), hashes.SHA1())", 3, "low"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\npriv.sign(m, ec.ECDSA(hashes.SHA1()))", 3, "medium"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\nbuilder.sign(private_key=k, algorithm=hashes.MD5())", 3, "medium"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\nalg = hashes.SHA1()\npriv.sign(m, pad, alg)", 4, "medium"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\ndsa.generate_private_key(key_size=1024)", 3, "high"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\ndh.generate_parameters(generator=2, key_size=512)", 3, "high"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\nrsa.generate_private_key(65537, 1024).sign(m, padding.PKCS1v15(), hashes.SHA1())", 3, "high"),
        ("from Crypto.PublicKey import RSA\nRSA.generate(1024)", 2, "high"),
        ("from Cryptodome.PublicKey import RSA\nRSA.generate(bits=1024)", 2, "high"),
        ("from Crypto.Cipher import PKCS1_v1_5\nPKCS1_v1_5.new(k)", 2, "medium"),
        ("from Crypto.Hash import SHA1\nfrom Crypto.Signature import pkcs1_15\nh = SHA1.new(m)\npkcs1_15.new(k).sign(h)", 4, "medium"),
        ("import rsa\nrsa.newkeys(512)", 2, "high"),
        ("import rsa\nrsa.encrypt(m, pub)", 2, "medium"),
        ("import rsa\nrsa.sign(m, k, 'SHA-1')", 2, "medium"),
        ("import paramiko\nparamiko.RSAKey.generate(1024)", 2, "high"),
        ("from paramiko import RSAKey\nRSAKey.generate(bits=1024)", 2, "high"),
        ("from OpenSSL import crypto\nk.generate_key(crypto.TYPE_RSA, 1024)", 2, "high"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, ec\nfrom cryptography.hazmat.primitives import hashes\nrsa.generate_private_key(*(65537,), key_size=1024)", 3, "high"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, ec\nfrom cryptography.hazmat.primitives import hashes\nk.sign(d, ec.ECDSA(algorithm=hashes.SHA1()))", 3, "medium"),
        ("from OpenSSL import crypto\nk.generate_key(type=crypto.TYPE_RSA, bits=1024)", 2, "high"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, ec\nfrom cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import utils\nk.sign(d, ec.ECDSA(utils.Prehashed(hashes.SHA1())))", 4, "medium"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, ec\nfrom cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import utils\nk.verify(s, d, ec.ECDSA(utils.Prehashed(hashes.SHA1())))", 4, "low"),
        ("from cryptography.hazmat.primitives.asymmetric import rsa, ec\nfrom cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import padding\nk.sign(d, padding.PSS(mgf=padding.MGF1(hashes.SHA1()), salt_length=32), hashes.SHA1())", 4, "medium"),
    ],
)
def test_python_mistakes_are_flagged(tmp_path, source, line, severity):
    assert found(py, "app.py", source, tmp_path) == [(line, severity)]


@pytest.mark.parametrize(
    "source",
    [
        "from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\nrsa.generate_private_key(public_exponent=65537, key_size=2048)",
        "from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\nrsa.generate_private_key(65537, 1 << 11)",
        "from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\nrsa.generate_private_key(65537, settings.BITS)",
        "from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\nrsa.generate_private_key(*args)",
        "from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\ndef make(bits):\n    return rsa.generate_private_key(65537, bits)",
        "from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\npriv.sign(m, padding.PKCS1v15(), hashes.SHA256())",
        "from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\npub.encrypt(m, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None))",
        "from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\npriv.sign(m, ec.ECDSA(hashes.SHA256()))",
        "from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\ndigest = hashes.Hash(hashes.SHA1())",
        "from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec, dsa, dh\nfrom cryptography.hazmat.primitives import hashes\nec.generate_private_key(ec.SECP256R1())",
        "from Crypto.PublicKey import RSA\nRSA.generate(3072)",
        "from Crypto.Cipher import PKCS1_OAEP\nPKCS1_OAEP.new(k)",
        "from Crypto.Signature import PKCS1_v1_5\nPKCS1_v1_5.new(k)",
        "from Crypto.Hash import SHA256\nfrom Crypto.Signature import pkcs1_15\npkcs1_15.new(k).sign(SHA256.new(m))",
        "import rsa\nrsa.sign(m, k, 'SHA-256')",
        "from OpenSSL import crypto\nk.generate_key(crypto.TYPE_RSA, 2048)",
        "rsa = Thing()\nrsa.encrypt(m, k)",
        "import cryptography\nbox.encrypt(m, k)\nkey.sign(m)",
        "# import rsa\nTEXT = 'rsa.newkeys(512)'",
        "from cryptography.hazmat.primitives.asymmetric import rsa, ec\nfrom cryptography.hazmat.primitives import hashes\nk.sign(d, ec.ECDSA(algorithm=hashes.SHA256()))",
        "from OpenSSL import crypto\nk.generate_key(type=crypto.TYPE_RSA, bits=2048)",
        "from OpenSSL import crypto\nk.generate_key()",
        "from cryptography.hazmat.primitives.asymmetric import rsa, ec\nfrom cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import utils\nk.sign(d, ec.ECDSA(utils.Prehashed(hashes.SHA256())))",
        "from cryptography.hazmat.primitives.asymmetric import rsa, ec\nfrom cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import padding\nk.sign(d, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())",
        "from cryptography.hazmat.primitives.asymmetric import rsa, ec\nfrom cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import padding\nk.sign(d, padding.PSS(mgf=padding.MGF1(hashes.SHA1()), salt_length=32), hashes.SHA256())",
    ],
)
def test_python_look_alikes_are_not_flagged(tmp_path, source):
    assert found(py, "app.py", source, tmp_path) == []


@pytest.mark.parametrize(
    "source, line, severity",
    [
        ("crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });", 1, "high"),
        ("const bits = 1024;\ngenerateKeyPair('rsa', { modulusLength: bits }, cb);", 2, "high"),
        ("generateKeyPair('rsa', {modulusLength:1536}, cb)", 1, "medium"),
        ("subtle.generateKey({ name: 'RSA-OAEP',\n  modulusLength: 1024, publicExponent: e, hash: 'SHA-256' }, true, ['encrypt']);", 2, "high"),
        ("o['modulusLength'] = 1024;", 1, "high"),
        ("const o = { 'modulusLength': 1024 }", 1, "high"),
        ("forge.pki.rsa.generateKeyPair(1024);", 1, "high"),
        ("forge.pki.rsa.generateKeyPair({ bits: 1024, e: 0x10001 });", 1, "high"),
        ("rsa.generateKeyPair({bits:512, workers: 2}, cb)", 1, "high"),
        ("const k = new NodeRSA({ b: 512 });", 1, "high"),
        ("key.setOptions({ encryptionScheme: 'pkcs1' })", 1, "medium"),
        ("publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_PADDING }, data);", 1, "medium"),
        ("crypto.privateDecrypt({ key: k, padding: constants.RSA_PKCS1_PADDING }, data);", 1, "medium"),
        ("crypto.publicEncrypt({ key, padding: RSA_NO_PADDING }, data);", 1, "high"),
        ("const padding = crypto.constants.RSA_PKCS1_PADDING;\nconst o = { key, padding };\ncrypto.publicEncrypt(o, data);", 3, "medium"),
        ("import JSEncrypt from 'jsencrypt';\nconst enc = new JSEncrypt();\nconst x = enc.encrypt(password);", 3, "medium"),
        ("import JSEncrypt from 'jsencrypt';\nconst enc = new JSEncrypt({ default_key_size: '1024' });", 2, "high"),
        ("import JSEncrypt from 'jsencrypt';\nthis.enc = new JSEncrypt();\nthis.enc.encrypt(password);", 3, "medium"),
        ("import forge from 'node-forge';\npublicKey.encrypt(data);", 2, "medium"),
        ("import forge from 'node-forge';\nkeys.privateKey.decrypt(data, 'RSAES-PKCS1-V1_5');", 2, "medium"),
        ("crypto.createSign('RSA-SHA1').update(d).sign(k);", 1, "medium"),
        ("createSign('sha1')", 1, "medium"),
        ("crypto.createVerify('RSA-SHA1')", 1, "low"),
        ("crypto.sign('sha1', d, k)", 1, "medium"),
        ('crypto.verify("md5", d, k, s)', 1, "low"),
        ("const a = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-1' };", 1, "medium"),
        ("const a = { name: 'RSA-PSS', hash: { name: 'SHA-1' } };", 1, "medium"),
        ("generateKeyPairSync('rsa', { modulusLength: 1024 }); createSign('sha1')", 1, "high"),
        ("const ALG = 'RSA-SHA1';\ncrypto.createSign(ALG).update(d).sign(k);", 2, "medium"),
        ("crypto.createSign('sha1WithRSAEncryption')", 1, "medium"),
        ("crypto.subtle.importKey('spki', d, {hash:'SHA-1', name:'RSA-PSS'}, false, ['verify'])", 1, "low"),
        ("crypto.subtle.importKey('spki', d, {name:'RSA-PSS', hash:'SHA-1'}, false, ['verify'])", 1, "low"),
        ("subtle.importKey('jwk', d, { name: 'RSASSA-PKCS1-v1_5', hash: { name: 'SHA-1' } }, true, ['verify'])", 1, "low"),
        ("subtle.importKey('jwk', d, { hash: { name: 'SHA-1' }, name: 'RSASSA-PKCS1-v1_5' }, true, ['sign'])", 1, "medium"),
        ("subtle.generateKey({ name: 'RSA-PSS', hash: 'SHA-1', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]) }, true, ['sign', 'verify'])", 1, "medium"),
        ("subtle.sign({ name: 'ECDSA', hash: 'SHA-1' }, k, d)", 1, "medium"),
        ("subtle.verify({ name: 'ECDSA', hash: 'SHA-1' }, k, s, d)", 1, "low"),
        ("const { sign } = require('node:crypto'); sign('sha1', data, privateKey)", 1, "medium"),
        ("import { createHash, verify as check } from 'crypto';\ncheck('RSA-SHA1', d, k, s)", 2, "low"),
        ("const { sign: s } = require('crypto');\ns('md5', d, k)", 2, "medium"),
        ("subtle.importKey('spki', d, {name: 'RSA-PSS', hash: {name: 'SHA-1',}}, true, ['verify'])", 1, "low"),
        ("import { createHash, sign } from 'node:crypto'; sign('md5', d, k)", 1, "medium"),
        ("subtle.importKey('spki', d, {name:'RSA-PSS', hash:{'name':'SHA-1'}}, true, ['verify'])", 1, "low"),
        ("import JSEncrypt from 'jsencrypt';\nconst enc = new JSEncrypt();\nenc.encrypt(data,);", 3, "medium"),
        ("import forge from 'node-forge';\npublicKey.encrypt(data,);", 2, "medium"),
        ("import {sign} from 'node:crypto';\nif (sign('md5', data, key)) { go(); }", 2, "medium"),
        ("import {sign} from 'node:crypto';\nfunction f(fn = sign) { return sign('md5', data, key); }", 2, "medium"),
        ("import { sign } from 'node:crypto';\nconst f = (sign) => sign + 1;\nsign('md5', data, key);", 3, "medium"),
        ("import { sign } from 'node:crypto';\nfunction f(sign) {\n  if (a) { sign('md5', d, k); }\n}\nsign('md5', data, key);", 5, "medium"),
        ("import { sign } from 'crypto';\nlist.map(sign => sign.a, sign('md5', d, k));", 2, "medium"),
        ("import {sign} from 'crypto';\nif /* crypto support */ (sign) { sign('md5', d, k); }", 2, "medium"),
        ("const a = () => { const { sign, verify } = require('crypto'); };\nconst b = () => { const { sign, verify } = require('crypto'); };\nconst c = () => { const { sign, verify } = require('crypto'); };\nconst d = () => { const { sign, verify } = require('crypto'); };\nconst { sign, verify: check } = require('crypto');\ncheck('md5', d, k, s);", 6, "low"),
    ],
)
def test_js_mistakes_are_flagged(tmp_path, source, line, severity):
    assert found(js, "app.ts", source, tmp_path) == [(line, severity)]


@pytest.mark.parametrize(
    "source",
    [
        "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
        "generateKeyPair('rsa', { modulusLength: config.bits }, cb)",
        "interface A { modulusLength: number; }",
        "if (k.modulusLength < 2048) throw e; if (k.modulusLength === 1024) no();",
        "export const makeKeys = (modulusLength = 3072) => generateKeyPairSync('rsa', { modulusLength })",
        "forge.pki.rsa.generateKeyPair({ bits: 2048 });",
        "jose.generateKeyPair('RS256')",
        "const k = new NodeRSA({ b: 2048 }); const j = new NodeRSA(pem);",
        "key.setOptions({ encryptionScheme: 'pkcs1_oaep', signingScheme: 'pkcs1-sha256' })",
        "crypto.publicEncrypt(key, data);",
        "crypto.publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, data);",
        "signer.sign({ key, padding: crypto.constants.RSA_PKCS1_PADDING })",
        "import JSEncrypt from 'jsencrypt';\nconst enc = new JSEncrypt();\nconst x = enc.encryptOAEP(password);",
        "import JSEncrypt from 'jsencrypt';\nconst enc = new JSEncrypt();\naes.encrypt(password);",
        "import forge from 'node-forge';\npublicKey.encrypt(data, 'RSA-OAEP', { md: forge.md.sha256.create() });",
        "publicKey.encrypt(data);",
        "createSign('RSA-SHA256'); createSign('sha256'); createHash('sha1'); createHmac('sha1', k)",
        "const a = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }; const b = { name: 'RSA-OAEP', hash: 'SHA-1' };",
        "// publicEncrypt({ key, padding: RSA_PKCS1_PADDING }, d)",
        "crypto.createSign(alg)",
        "crypto.sign(null, d, k)",
        "const a = [{ name: 'RSA-OAEP', hash: 'SHA-1' }, { name: 'RSA-PSS', hash: 'SHA-256' }]",
        "import { sign } from './payments';\nsign('MD5', params)",
        "import { sign } from 'node:crypto';\nsign('sha256', d, k); o.sign('sha1')",
        "import { createHash as sign } from 'node:crypto'; sign('md5')",
        "const { createHash: sign, createHmac: verify } = require('crypto'); sign('md5'); verify('sha1', k)",
        "import {sign} from 'node:crypto';\nfunction format(sign) {\n  return sign('md5', data, key);\n}",
        "import { sign } from 'node:crypto';\nconst f = (d, { sign }) => { return sign('md5', d); };",
        "import { sign } from 'crypto';\n" + "function f(sign) {}\n" * 1001 + "function last(sign) { sign('md5', data, key); }",
        "import { sign } from 'crypto';\nlist.map(sign => sign('md5'), [1, 2]);",
    ],
)
def test_js_look_alikes_are_not_flagged(tmp_path, source):
    assert found(js, "app.ts", source, tmp_path) == []


@pytest.mark.parametrize(
    "script, filename, source",
    [
        (py, "tests/test_api.py", "import rsa\nrsa.newkeys(512)"),
        (js, "app.test.ts", "generateKeyPairSync('rsa', { modulusLength: 1024 })"),
    ],
)
def test_test_files_are_left_out(tmp_path, script, filename, source):
    assert found(script, filename, source, tmp_path) == []


def test_one_name_for_sign_and_verify_gets_the_higher_severity(tmp_path):
    source = (
        "const { sign: op } = require('crypto');\nfunction check() {\n  const { verify: op } = require('crypto');\n"
        "  return op('sha1', d, k, s);\n}\nop('sha1', d, k);"
    )
    assert found(js, "app.js", source, tmp_path) == [(4, "medium"), (6, "medium")]
    source = "const { sign: a, verify: b } = require('crypto');\na('sha1', d, k);\nb('sha1', d, k, s);"
    assert found(js, "app.js", source, tmp_path) == [(2, "medium"), (3, "low")]


HOSTILE = {
    "open calls": "publicEncrypt(" * 50_000,
    "open keys": "generateKeyPair({ bits: " * 30_000,
    "sizes": "modulusLength: a, " * 40_000,
    "ciphers": "publicKey.encrypt(a) " * 40_000,
    "long name": "a" * 600_000,
    "spaces": "modulusLength" + " " * 600_000,
    "signatures": "'RSA-PSS' hash " * 40_000,
    "hashes": "hash: 'SHA-1' " * 40_000,
    "names": "name: 'RSA-PSS', hash: 'SHA-1' } , a , [ " * 20_000,
    "imports": "{ sign as a, verify as b } from 'crypto'; a('md5') " * 15_000,
    "encryptors": "a = new JSEncrypt " * 40_000,
}


@pytest.mark.parametrize("kind", HOSTILE)
def test_js_hostile_files_stay_fast(kind):
    started = time.perf_counter()
    list(js.ks010_weak_rsa("a.js", "javascript", "const forge = x;\n" + HOSTILE[kind]))
    assert time.perf_counter() - started < MAX_SECONDS


PYTHON_HOSTILE = {
    "many keys": "rsa.newkeys(BITS)\n" * 30_000,
    "a big call": "key.sign(" + "a, " * 100_000 + ")\n",
    "a shared big value": "D = f(" + "a, " * 20_000 + ")\n" + "k.sign(D)\n" * 20_000,
    "nested calls": "D = f(f(1, 2, 3), f(1, 2, 3), f(1, 2, 3))\n" + "k.sign(D, D, D)\n" * 20_000,
    "many options": "k.encrypt(" + ", ".join(f"a{n}=1" for n in range(30_000)) + ")\n",
}


@pytest.mark.parametrize("kind", PYTHON_HOSTILE)
def test_python_hostile_files_stay_fast(kind):
    started = time.perf_counter()
    list(py.ks010_weak_rsa("a.py", "python", "import rsa\n" + PYTHON_HOSTILE[kind]))
    assert time.perf_counter() - started < MAX_SECONDS
