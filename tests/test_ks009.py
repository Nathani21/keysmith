"""KS009: JWTs accepted without a proper check, or made to last for ever."""

import time

import pytest

import scan_js_8 as js
import scan_python_9 as py
from speed import MAX_SECONDS


def found(script, filename, source, tmp_path):
    """(line, severity) of every KS009 finding."""
    target = tmp_path / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source + "\n", encoding="utf-8")
    result = script.scan_path(tmp_path)
    assert not result.skipped
    return [(f.line, f.severity) for f in result.findings if f.rule == "KS009"]


@pytest.mark.parametrize(
    "source, line, severity",
    [
        ("import jwt\njwt.decode(t, options={'verify_signature': False})", 2, "high"),
        ("import jwt\njwt.decode(t, k, verify=False)", 2, "high"),
        ("import jwt\njwt.decode(t, k)", 2, "medium"),
        ("import jwt\njwt.decode(t, k, algorithms=['none'])", 2, "high"),
        ("import jwt\njwt.decode(t, k, algorithms=['HS256', 'none'])", 2, "high"),
        ("import jwt\njwt.decode(t, k, algorithms=['HS256','RS256'])", 2, "medium"),
        ("import jwt\nh = jwt.get_unverified_header(t)\njwt.decode(t, k, algorithms=[h['alg']])", 3, "high"),
        ("import jwt\nh = jwt.get_unverified_header(t)\nalg = h.get('alg')\njwt.decode(t, k, algorithms=[alg])", 4, "high"),
        ("import jwt\njwt.decode(t, k, algorithms=jwt.algorithms.get_default_algorithms())", 2, "medium"),
        ("import jwt\njwt.decode(t, k, algorithms=['HS256'], options={'verify_exp': False})", 2, "medium"),
        ("import jwt\njwt.decode(t, options={'verify_signature': False})\njwt.decode(t, k, algorithms=['HS256'])", 2, "medium"),
        ("import jwt\njwt.encode({'sub': u}, k, algorithm='HS256')", 2, "medium"),
        ("import jwt\np = {'sub': u}\njwt.encode(p, k)", 3, "medium"),
        ("import jwt\np = {'sub': u}\nprint(p['sub']); jwt.encode(p, k)", 3, "medium"),
        ("import jwt\njwt.encode({'exp': e}, None, algorithm=None)", 2, "high"),
        ("import jwt\njwt.encode({'exp': e}, '', algorithm=None)", 2, "high"),
        ("import jwt\njwt.encode({'exp': e}, k, algorithm='None')", 2, "high"),
        ("import jwt\njwt.encode({'exp': e}, '', algorithm='none')", 2, "high"),
        ("from jose import jwt\njwt.get_unverified_claims(t)", 2, "high"),
        ("from jose import jwt\njwt.decode(t, k)", 2, "medium"),
        ("import jwt\nx = jwt.get_unverified_header(t)\njwt.decode(t, k, algorithms=[x['alg']])", 3, "high"),
        ("import jwt\njwt.decode(t, k, algorithms=jwt.get_unverified_header(t)['alg'])", 2, "high"),
        ("import jwt\njwt.decode(t, k, None, {'verify_signature': False})", 2, "high"),
        ("import jwt\nA = 'none'\njwt.encode({'exp': 1}, k, A)", 3, "high"),
        ("import jwt\njwt.encode(dict(sub=1), k)", 2, "medium"),
        ("import jwt\njwt.decode(t, k, algorithms=None)", 2, "medium"),
        ("import jwt\nO = {'verify_signature': False}\njwt.decode(t, options=O)", 3, "high"),
        ("import jwt\njwt.decode(t, k, algorithms=['HS256'], options=dict(verify_signature=False))", 2, "high"),
        ("from jwt import decode\ndecode(t, options={'verify_signature': False})", 2, "high"),
        ("import jwt\noptions = {'verify_signature': False}\njwt.decode(t, k, algorithms=['HS256'], options=options)", 3, "high"),
        ("from jose import jws\njws.verify(t, k, ['HS256'], False)", 2, "high"),
        ("from jose import jws\njws.verify(t, k, ['HS256'], verify=False)", 2, "high"),
        ("import jwt\nclass Auth:\n    options = {'verify_signature': False}\nclass Http:\n    options = {}\nHttp.options['timeout'] = 10\njwt.decode(t, k, algorithms=['HS256'], options=Auth.options)", 7, "high"),
        ("import jwt\noptions = {'verify_signature': False}\nHttp.options['timeout'] = 10\njwt.decode(t, k, algorithms=['HS256'], options=options)", 4, "high"),
        ("import jwt\ndata['a']['b'] = 1\njwt.encode({'sub': u}, k)", 3, "medium"),
        ("import jwt\nf()['b'] = 1\n\njwt.encode({'sub': u}, k)", 4, "medium"),
        ("import jwt\ndef a():\n    claims = {'sub': 1}\n    return jwt.encode(claims, k)\ndef b():\n    claims = {'sub': 2}\n    claims['exp'] = 1\n    return jwt.encode(claims, k)", 4, "medium"),
        ("import jwt\nclaims = {'exp': 1}\ndef make():\n    claims = {'sub': 1}\n\n    def inner():\n        return jwt.encode(claims, k)", 7, "medium"),
        ("import jwt\ndef a():\n    options = {'verify_signature': True}\n    return jwt.decode(t, k, algorithms=['HS256'], options=options)\ndef b():\n    options = {'verify_signature': False}; return jwt.decode(t, options=options)", 6, "medium"),
        ("import jwt\nclaims = {'sub': 1}\npayload = claims\njwt.encode(payload, k)", 4, "medium"),
    ],
)
def test_python_mistakes_are_flagged(tmp_path, source, line, severity):
    assert found(py, "app.py", source, tmp_path) == [(line, severity)]


@pytest.mark.parametrize(
    "source",
    [
        "import jwt\njwt.decode(t, k, algorithms=['HS256'])",
        "import jwt\njwt.decode(t, k, ['HS256'])",
        "import jwt\njwt.decode(t, k, algorithms=['RS256','ES256'])",
        "import jwt\njwt.decode(t, k, **kw)",
        "import jwt\njwt.decode(t, k, algorithms=settings.ALGS)",
        "import jwt\njwt.encode({'sub': u, 'exp': e}, k)",
        "import jwt\np = {'sub': u}\np['exp'] = e\njwt.encode(p, k)",
        "import jwt\np = {'sub': u}\np.update(exp=e)\njwt.encode(p, k)",
        "import jwt\np = {'sub': u}\np |= {'exp': e}\njwt.encode(p, k)",
        "import jwt\nclass A:\n  p = {'sub': 1}\n  def f(self):\n    self.p['exp'] = e\n    jwt.encode(self.p, k)",
        "import jwt\njwt.encode({**c}, k)",
        "import jwt\njwt.encode(payload, k)",
        "import jwt\njwt.encode({'exp': e}, k, algorithm=None)",
        "import jwt\ndef f(data):\n  d = data.copy()\n  d.update({'exp': e})\n  return jwt.encode(d, K)",
        "from jose import jwt\njwt.decode(t, k, algorithms=ALGORITHMS.HS256)",
        "import jwt\njwt.decode(t, k, algorithms=[jwk['alg']])",
        "import jwt\njwt.decode(t, k, algorithms=[key.get('alg','RS256')])",
        "import jwt\nself.jwt.decode(t)",
        "import jwt\njwt.get_unverified_header(t)",
        "import jwt\njwt.encode(dict(sub=1, exp=2), k)",
        "import jwt\njwt.decode(*a)",
        "from authlib.jose import jwt\njwt.decode(t, k)",
        "import jwt\noptions = {'verify_signature': False}\noptions['verify_signature'] = True\njwt.decode(t, k, algorithms=['HS256'], options=options)",
        "from jose import jws\njws.verify(t, k, ['HS256'], True)",
        "from jose import jws\njws.verify(t, k, ['HS256'])",
        "import jwt\nclass Auth:\n    options = {'verify_signature': False}\nAuth.options['verify_signature'] = True\njwt.decode(t, k, algorithms=['HS256'], options=Auth.options)",
        "import jwt\nCLAIMS = {'sub': 1}\ndef a():\n    CLAIMS['exp'] = 1\ndef b():\n    return jwt.encode(CLAIMS, k)",
        "import jwt\ndef a():\n    claims = {'sub': 1}\n    def add():\n        claims['exp'] = 1\n    add()\n    return jwt.encode(claims, k)",
        "import jwt\nclaims = {'exp': 2000000000}\ndef make():\n    class Config:\n        claims = {'sub': 1}\n    return jwt.encode(claims, k)",
        "import jwt\ndef make(claims=None):\n    if claims is None:\n        claims = {'sub': 1}\n    return jwt.encode(claims, k)\nmake({'exp': 2000000000})",
        "import jwt\nclaims = {'exp': 1}\ndef make(token=jwt.encode(claims, k)):\n    claims = {'sub': 1}\n    return token",
        "import jwt\ndef make():\n    global claims\n    claims = {'sub': 1}\n    return jwt.encode(claims, k)\nclaims = {'exp': 2}",
        "import jwt\nclaims = {'sub': 1}\ndef unrelated():\n    claims = {'exp': 2}\ndef make():\n    from config import claims\n    return jwt.encode(claims, k)",
        "import jwt\noptions = {'verify_signature': False}\ndef harden():\n    global options\n    options['verify_signature'] = True\ndef read():\n    return jwt.decode(t, k, algorithms=['HS256'], options=options)",
        "import jwt\nclaims = {'sub': 1}\ndef fix():\n    global claims\n    claims = {'exp': 1}\ndef make():\n    return jwt.encode(claims, k)",
        "import jwt\ndef outer():\n    claims = {'sub': 1}\n    def add():\n        nonlocal claims\n        claims['exp'] = 1\n    add()\n    return jwt.encode(claims, k)",
        "import jwt\ndef make():\n    claims = {'sub': 'u'}\n    payload = claims\n    payload['exp'] = 2\n    return jwt.encode(claims, k)\ndef other():\n    claims = {'exp': 2}\n    return jwt.encode(claims, k)",
        "import jwt\noptions = {'verify_signature': False}\ndef unrelated():\n    options = {'verify_signature': True}\ndef read(config):\n    match config:\n        case {'options': options}:\n            return jwt.decode(t, k, algorithms=['HS256'], options=options)",
        "import jwt\noptions = {'verify_signature': False}\ndef unrelated():\n    options = {'verify_signature': True}\ndef read(config):\n    match config:\n        case {'a': 1, **options}:\n            return jwt.decode(t, k, algorithms=['HS256'], options=options)",
    ],
)
def test_python_look_alikes_are_not_flagged(tmp_path, source):
    assert found(py, "app.py", source, tmp_path) == []


@pytest.mark.parametrize(
    "source, line, severity",
    [
        ("import jwt from 'jsonwebtoken';\njwt.sign({ id: u.id }, SECRET);", 2, "medium"),
        ("import jwt from 'jsonwebtoken';\njwt.sign({ id }, SECRET, { algorithm: 'HS256' });", 2, "medium"),
        ("import jwt from 'jsonwebtoken';\njwt.sign({ id }, SECRET, (e, t) => {});", 2, "medium"),
        ("import jwt from 'jsonwebtoken';\nconst p = { id };\njwt.sign(p, SECRET);", 3, "medium"),
        ("import jwt from 'jsonwebtoken';\nconst u = jwt.decode(token);", 2, "medium"),
        ("import jwt from 'jsonwebtoken';\njwt.verify(t, k, { algorithms: ['none'] });", 2, "high"),
        ("import jwt from 'jsonwebtoken';\njwt.verify(t, k, { algorithms: ['HS256', 'none'] });", 2, "high"),
        ("import jwt from 'jsonwebtoken';\njwt.verify(t, k, { algorithms: ['HS256', 'RS256'] });", 2, "medium"),
        ("import jwt from 'jsonwebtoken';\njwt.verify(t, k, { algorithms: [d.header.alg] });", 2, "high"),
        ("import jwt from 'jsonwebtoken';\njwt.verify(t, k, { algorithms: [d.header['alg']] });", 2, "high"),
        ("import jwt from 'jsonwebtoken';\njwt.verify(t, k, { ignoreExpiration: true });", 2, "medium"),
        ("import jwt from 'jsonwebtoken';\njwt.sign({ exp }, '', { algorithm: 'none' });", 2, "high"),
        ("const { sign } = require('jsonwebtoken');\nsign({ id }, K);", 2, "medium"),
        ("import { sign as s, verify } from 'jsonwebtoken'\ns({ id }, K)", 2, "medium"),
        ("import * as JWT from 'jsonwebtoken'\nconst x = JWT.decode<User>(t)", 2, "medium"),
        ("import token, { JwtPayload } from 'jsonwebtoken'\ntoken.sign({ id }, K)", 2, "medium"),
        ("import { SignJWT } from 'jose'\nawait new SignJWT({ id })\n  .setProtectedHeader({ alg: 'HS256' })\n  .sign(k)", 2, "medium"),
        ("import { decodeJwt } from 'jose'\nconst c = decodeJwt(t)", 2, "medium"),
        ("import { UnsecuredJWT } from 'jose'\nnew UnsecuredJWT({}).encode()", 2, "high"),
        ("import jwt from 'jsonwebtoken';\nconst { alg } = jwt.decode(t, { complete: true }).header;\njwt.verify(t, k, { algorithms: [alg] });", 3, "high"),
        ("import jwt from 'jsonwebtoken';\nconst alg = decoded.header.alg;\njwt.verify(t, k, { algorithms: [alg] });", 3, "high"),
        ("import jwt from 'jsonwebtoken';\njwt.verify(t, k, { algorithms: [decoded!.header.alg as Algorithm] });", 2, "high"),
        ("import jwt from 'jsonwebtoken';\njwt.verify(t, k, { algorithms: [d?.header?.alg] });", 2, "high"),
        ("import jwt from 'jsonwebtoken';\nconst A = ['HS256', 'RS256'];\njwt.verify(t, k, { algorithms: A });", 3, "medium"),
        ("import jwt from 'jsonwebtoken';\nbcrypt.verify(a, b); jwt.decode(t)", 2, "medium"),
        ("import jwt from 'jsonwebtoken';\njwt.sign({}, K)", 2, "medium"),
        ('import jwt from \'jsonwebtoken\';\njwt.verify(t, k, {algorithms:[\'HS256\',"none"]})', 2, "high"),
        ("var a = require('a'), jwt = require('jsonwebtoken')\njwt.sign({ id }, K)", 2, "medium"),
        ("import { decodeProtectedHeader, jwtVerify } from 'jose'\njwtVerify(t, k, { algorithms: [decodeProtectedHeader(t).alg] })", 2, "high"),
        ("import * as jose from 'jose';\nconst x = 1;\nawait new jose.SignJWT({ sub: 'u' })\n  .setProtectedHeader({ alg: 'HS256' })\n  .sign(k);", 3, "medium"),
        ("import { SignJWT as Token } from 'jose';\nawait new Token({ sub: 'u' }).sign(k)", 2, "medium"),
        ("import * as jose from 'jose';\njose.decodeJwt(t)", 2, "medium"),
        ("const jose = require('jose')\njose.UnsecuredJWT.decode(t)", 2, "high"),
        ("import jwt from 'jsonwebtoken'\njwt.sign({ id }, K, ({ issuer: 'a' }))", 2, "medium"),
        ("import jwt from 'jsonwebtoken'\njwt.sign({ id }, K, (e: Error | null, t?: string): void => {})", 2, "medium"),
        ("import jwt from 'jsonwebtoken'\njwt.sign({ id }, K, async (e, t) => { done(t) })", 2, "medium"),
        ("import { decode, verify } from 'jsonwebtoken'\ndecode(t)", 2, "medium"),
        ("import jwt from 'jsonwebtoken'\nconst check = jwt.verify\njwt.decode(t)", 3, "medium"),
        ("import { decodeJwt, jwtVerify } from 'jose'\ndecodeJwt(t)", 2, "medium"),
        ("import jwt from 'jsonwebtoken'\nconst { sign } = jwt\nsign({ id }, K)", 3, "medium"),
        ("import jwt from 'jsonwebtoken'\nfunction verifyToken(t) { return jwt.decode(t) }\nverifyToken(x)", 2, "medium"),
        ("import jwt from 'jsonwebtoken'\nconst verifyToken = (t) => jwt.decode(t)\nverifyToken(x)", 2, "medium"),
        ("import jwt from 'jsonwebtoken'\nclass A { verifyToken(t: string): any {\n return jwt.decode(t) } }", 3, "medium"),
        ("import jwt from 'jsonwebtoken'\nconst BAD = 'none'\njwt.verify(t, k, { algorithms: ['HS256', BAD] })", 3, "high"),
        ("import jwt from 'jsonwebtoken'\nconst OTHER = 'RS256'\njwt.verify(t, k, { algorithms: ['HS256', OTHER] })", 3, "medium"),
        ("import jwt from 'jsonwebtoken';\nconst check = jwt.verify.bind(jwt);\njwt.decode(t)", 3, "medium"),
        ("import jwt from 'jsonwebtoken';\njwt.decode.call(null, t)", 2, "medium"),
        ("import { SignJWT } from 'jose'\nnew SignJWT({ sub: 'u' }).setIssuedAt(new Date()).sign(k)", 2, "medium"),
        ("import { SignJWT } from 'jose'\nnew SignJWT().setSubject(u).sign(k)", 2, "medium"),
        ("import { SignJWT } from 'jose';\nnew SignJWT({sub: (() => { return u; })()})\n  .setProtectedHeader({alg: 'HS256'}).sign(k);", 2, "medium"),
        ("import jwt from 'jsonwebtoken';\njwt.sign.apply({}, [{sub: u}, key]);", 2, "medium"),
        ("import jwt from 'jsonwebtoken';\njwt.sign.call(null, {sub: u}, key);", 2, "medium"),
        ("import { SignJWT } from 'jose'\nconst b = new SignJWT({ sub: u })\nb.setIssuedAt()\nawait b.sign(k)", 2, "medium"),
        ("import { SignJWT } from 'jose';\nnew SignJWT({ sub: u, data: {a: {b: {c: {d: {e: {f: {g: 1}}}}}}} }).sign(k);", 2, "medium"),
        ("import { SignJWT } from 'jose';\n(new SignJWT({sub: u})).sign(k);", 2, "medium"),
        ("import { SignJWT } from 'jose';\nconst t = await (new SignJWT({sub: u})).setIssuedAt().sign(k);", 2, "medium"),
        ("import { SignJWT } from 'jose';\nnew SignJWT({sub: 'u', type: 'SignJWT'}).sign(k);", 2, "medium"),
        ("import { SignJWT } from 'jose';\nnew SignJWT({sub: 'u', SignJWT: 1}).sign(k);", 2, "medium"),
        ("import { SignJWT } from 'jose';\nconst f = () => (new SignJWT({sub: 'u'})).sign(k);", 2, "medium"),
        ("import { SignJWT } from 'jose';\nnew SignJWT({\n  sub: 'u',\n  extra: new SignJWT({exp: 2000000000})\n}).sign(k);", 2, "medium"),
        ("import { SignJWT } from 'jose';\nnew SignJWT({sub: u, a: b ? 1 : 2})?.setIssuedAt().sign(k);", 2, "medium"),
    ],
)
def test_js_mistakes_are_flagged(tmp_path, source, line, severity):
    assert found(js, "app.ts", source, tmp_path) == [(line, severity)]


@pytest.mark.parametrize(
    "source",
    [
        "import jwt from 'jsonwebtoken';\njwt.sign({ id: u.id }, SECRET, { expiresIn: '1h' });",
        "import jwt from 'jsonwebtoken';\njwt.sign({ id, exp: e }, SECRET);",
        "import jwt from 'jsonwebtoken';\njwt.sign(payload, SECRET);",
        "import jwt from 'jsonwebtoken';\njwt.sign({ ...user }, SECRET);",
        "import jwt from 'jsonwebtoken';\njwt.sign({ id }, SECRET, options);",
        "import jwt from 'jsonwebtoken';\nconst p = { id };\np.exp = 1;\njwt.sign(p, SECRET);",
        "import jwt from 'jsonwebtoken';\nconst u = jwt.decode(token);\njwt.verify(token, key(u));",
        "import jwt from 'jsonwebtoken';\njwt.verify(t, k, { algorithms: ['RS256', 'ES256'] });",
        "import jwt from 'jsonwebtoken';\njwt.verify(t, k, { ignoreExpiration: false });",
        "import jwt from 'jsonwebtoken';\njwt.verify(t, k);",
        "import jwt from 'jwt-simple';\njwt.decode(t, k)",
        "this.jwtService.sign({ id });",
        "import { SignJWT } from 'jose'\nawait new SignJWT({ id }).setProtectedHeader({ alg: 'HS256' }).setExpirationTime('1h').sign(k)",
        "import { decodeJwt, jwtVerify } from 'jose'\nconst c = decodeJwt(t); await jwtVerify(t, k)",
        "// jwt.verify(t, k, { algorithms: ['none'] })",
        "import jwt from 'jsonwebtoken';\nconst alg = 'RS256';\njwt.verify(t, k, { algorithms: [alg] });",
        "import jwt from 'jsonwebtoken';\njwt.verify(t, k, { algorithms: [jwk.alg] });",
        "import jwt from 'jsonwebtoken';\nconst A = ['HS256'];\njwt.verify(t, k, { algorithms: A });",
        "import jwt from 'jsonwebtoken';\nawait promisify(jwt.verify)(t, k); jwt.decode(t)",
        "import jwt from 'jsonwebtoken';\njwt.sign({ id }, process.env.S!, { 'expiresIn': 60 })",
        "import jwt from 'jsonwebtoken';\nx.jwt.sign({ id }, K)",
        "import jwt from 'jsonwebtoken';\njwt.sign({}, K, { expiresIn })",
        "import jwt from 'jsonwebtoken';\njwt.sign({ id: '" + "a" * 3000 + "' }, K, { expiresIn: 1 })",
        "import { SignJWT } from 'jose'\nnew SignJWT(claims).setProtectedHeader({ alg }).sign(k)",
        "const x = { algorithms: ['HS256','RS256'] }",
        "import * as jose from 'jose';\nnew jose.SignJWT({ sub: 'u' }).setExpirationTime('1h').sign(k)",
        "import { SignJWT } from 'jose';\nnew SignJWT({ exp: 2000000000 }).sign(k)",
        "import { SignJWT } from 'other'\nnew SignJWT({ a: 1 }).sign(jwtKey)",
        "import jwt from 'jsonwebtoken'\njwt.sign({ id }, K, ({ expiresIn: '1h' }))",
        "import jwt from 'jsonwebtoken'\njwt.sign({ id }, K, (a ? b : c))",
        "import { decode, verify } from 'jsonwebtoken'\ndecode(t); verify<P>(t, k)",
        "import { decode, verify as check } from 'jsonwebtoken'\ndecode(t); check(t, k)",
        "import jwt from 'jsonwebtoken'\nconst { sign, verify } = jwt\njwt.decode(t); verify(t, k)",
        "import jwt from 'jsonwebtoken'\nimport { verifyToken } from './auth'\nif (verifyToken(t)) { jwt.decode(t) }",
        "import jwt from 'jsonwebtoken'\nconst { alg } = decoded.header\njwt.verify(t, k, { algorithms: ['HS256', jwk.alg] })",
        "import jwt from 'jsonwebtoken';\njwt.verify.call(null, t, k); jwt.decode(t)",
        "import jwt from 'jsonwebtoken';\njwt.verify.apply(null, [t, k]); jwt.decode(t)",
        "import { SignJWT } from 'jose';\nconst unused = new SignJWT({ sub: 'u' });\nawait new SignJWT({ exp: 2000000000 }).sign(k);",
        "import { SignJWT } from 'jose'\nconst unused = new SignJWT({ sub: 'u' })\nawait new SignJWT({ exp: 2000000000 }).sign(k)",
        "import jwt from 'jsonwebtoken';\njwt.sign.apply({}, [{ exp: 2000000000 }, key]);",
        "import jwt from 'jsonwebtoken';\njwt.sign.call({}, { exp: 2000000000 }, key);",
        "import { SignJWT } from 'jose';\nnew SignJWT({sub: (() => { return u; })()}).setExpirationTime(f(() => { g(); })).sign(k);",
        "import { SignJWT } from 'jose'\nnew SignJWT({ sub: 'u' })",
        "import jwt from 'jsonwebtoken';\njwt.sign.call(null, {sub: u}, key, { expiresIn: '1h' });",
        "import jwt from 'jsonwebtoken';\njwt.sign.apply(null, args);",
        "import jwt from 'jsonwebtoken';\njwt.sign.apply(null, [{sub: u}, key, { expiresIn: 60 }]); jwt.sign.apply(null)",
        "import { SignJWT } from 'jose';\nconst sign = new SignJWT({sub: u}).sign;",
        "import { SignJWT } from 'jose';\nf(new SignJWT({ sub: u })); key.sign(d)",
        "import { SignJWT } from 'jose';\n(new SignJWT({sub: u})).setExpirationTime('1h').sign(k);",
        "import { SignJWT } from 'jose';\naddClaims(new SignJWT({ sub: u })).sign(k)",
        "import { SignJWT } from 'jose';\naddClaims?.(new SignJWT({sub: u})).sign(k);",
        "import { SignJWT } from 'jose';\naddClaims<SignJWT>(new SignJWT({sub: 'u'})).sign(k);",
        "import { SignJWT } from 'jose';\naddClaims!(new SignJWT({sub: 'u'})).sign(k);",
        "import { SignJWT } from 'jose';\n(new SignJWT({sub: u}), expiring).sign(k);",
        "import { SignJWT } from 'jose';\n(new SignJWT({sub: u}) && expiring).sign(k);",
        "import { SignJWT } from 'jose';\n(new SignJWT({sub: u}) ? a : b).sign(k);",
    ],
)
def test_js_look_alikes_are_not_flagged(tmp_path, source):
    assert found(js, "app.ts", source, tmp_path) == []


def test_each_line_gets_its_worst_problem_once(tmp_path):
    python = "import jwt\njwt.decode(t, k, algorithms=['none'], options={'verify_exp': False}); jwt.encode({'a': 1}, k)"
    assert found(py, "app.py", python, tmp_path) == [(2, "high")]
    script = "import jwt from 'jsonwebtoken';\njwt.verify(t, k, { algorithms: ['none'], ignoreExpiration: true });"
    (tmp_path / "app.py").unlink()
    assert found(js, "app.js", script, tmp_path) == [(2, "high")]


@pytest.mark.parametrize(
    "script, filename, source",
    [
        (py, "tests/test_api.py", "import jwt\njwt.decode(t, options={'verify_signature': False})"),
        (js, "app.test.ts", "import jwt from 'jsonwebtoken';\njwt.sign({ id }, K)"),
    ],
)
def test_test_files_are_left_out(tmp_path, script, filename, source):
    assert found(script, filename, source, tmp_path) == []


START = "import jwt from 'jsonwebtoken'; import 'jose'\nx = { algorithms: [alg] }\n"
HOSTILE = {
    "open calls": "jwt.sign(" * 60_000,
    "open lists": "algorithms: [" * 50_000,
    "lists": "algorithms: [alg] " * 50_000,
    "imports": "import a, " * 50_000,
    "commas": "a, " * 200_000,
    "open braces": "{ alg " * 80_000,
    "headers": "header" * 80_000,
    "spaces": "const { alg } = " + " " * 400_000,
    "verifiers": "verify(a) " * 50_000,
    "unpacked": "{ a } = b " * 50_000,
    "spaces after header": "const a = header" + " " * 1900 + "(x)\ny = { algorithms: a }\n",
    "open constructors": "import { SignJWT } from 'jose'\n" + "new SignJWT(" * 80_000,
    "open constructors and signs": "import { SignJWT } from 'jose'\n" + "new SignJWT(.sign(){}" * 45_000,
    "nested chains": "import { SignJWT } from 'jose'\n" + ("new SignJWT(" + "({" * 700 + ")") * 400,
    "chains": "new SignJWT(a)." * 30_000,
}


@pytest.mark.parametrize("kind", HOSTILE)
def test_js_hostile_files_stay_fast(kind):
    started = time.perf_counter()
    list(js.ks009_jwt("a.js", "javascript", START + HOSTILE[kind]))
    assert time.perf_counter() - started < MAX_SECONDS


PYTHON_HOSTILE = {
    "many tokens": "jwt.encode(p, k)\n" * 20_000,
    "a big dictionary": "D = {" + "'a': 1, " * 40_000 + "}\n" + "jwt.encode(D, k)\n" * 20_000,
    "a big dict call": "D = dict(" + ", ".join(f"a{n}=1" for n in range(20_000)) + ")\n" + "jwt.encode(D, k)\n" * 20_000,
    "a big list": "A = [" + "'HS256', " * 20_000 + "]\n" + "jwt.decode(t, k, algorithms=A)\n" * 8_000,
}


@pytest.mark.parametrize("kind", PYTHON_HOSTILE)
def test_python_hostile_files_stay_fast(kind):
    started = time.perf_counter()
    list(py.ks009_jwt("a.py", "python", "import jwt\n" + PYTHON_HOSTILE[kind]))
    assert time.perf_counter() - started < MAX_SECONDS
