"""KS008: TLS certificate checks turned off, or never turned on."""

import time

import pytest

import scan_js_7 as js
import scan_python_8 as py
from speed import MAX_SECONDS

REQUESTS = "import requests\n"
SSL = "import ssl\nctx = ssl.create_default_context()\n"


def found(script, filename, source, tmp_path):
    """(line, severity) of every KS008 finding."""
    target = tmp_path / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source + "\n", encoding="utf-8")
    result = script.scan_path(tmp_path)
    assert not result.skipped
    return [(f.line, f.severity) for f in result.findings if f.rule == "KS008"]


@pytest.mark.parametrize(
    "source, line",
    [
        (f"{REQUESTS}requests.get(url, verify=False)", 2),
        (f"{REQUESTS}s = requests.Session()\ns.verify = False", 3),
        (f"{REQUESTS}VERIFY = False\nrequests.post(url, verify=VERIFY)", 3),
        (f"{REQUESTS}def get(url, verify=False):\n    return requests.get(url, verify=verify)", 3),
        (f"{REQUESTS}class Api:\n    verify = False\n    def get(self):\n        requests.get(url, verify=self.verify)", 5),
        ("client.post(url, json=data, verify=False)", 1),
        ("import httpx\nc = httpx.AsyncClient(verify=False)", 2),
        ("import boto3\nc = boto3.client('s3', verify=False)", 2),
        ("import ssl\nssl._create_default_https_context = ssl._create_unverified_context", 2),
        ("import ssl\nurlopen(url, context=ssl._create_unverified_context())", 2),
        ("from ssl import _create_unverified_context\nc = _create_unverified_context()", 2),
        (f"{SSL}ctx.check_hostname = False", 3),
        (f"{SSL}ctx.check_hostname = False\nctx.verify_mode = ssl.CERT_NONE", 4),
        ("import urllib3\nurllib3.PoolManager(cert_reqs='CERT_NONE')", 2),
        ("import urllib3, ssl\nurllib3.PoolManager(cert_reqs=ssl.CERT_NONE)", 2),
        ("import urllib3\nfrom ssl import CERT_NONE\nurllib3.PoolManager(cert_reqs=CERT_NONE)", 3),
        ("import urllib3\nurllib3.HTTPSConnectionPool(host, assert_hostname=False)", 2),
        ("import urllib3, ssl\nMODE = ssl.CERT_NONE\nurllib3.PoolManager(cert_reqs=MODE)", 3),
        ("import urllib3\nMODE = 'CERT_NONE'\nurllib3.PoolManager(cert_reqs=MODE)", 3),
        (f"{SSL}MODE = ssl.CERT_NONE\nctx.verify_mode = MODE", 4),
        (f"import requests\n{SSL}ctx.minimum_version = ssl.TLSVersion.TLSv1; requests.get(url, verify=False)", 4),
        (f"{REQUESTS}requests.get('https://localhost:1234@acme.io/', verify=False)", 2),
        ("import ssl\nssl.wrap_socket(s, server_side=0, cert_reqs=ssl.CERT_NONE)", 2),
        ("import ssl\nssl.wrap_socket(s, server_side=SIDES[0], cert_reqs=ssl.CERT_NONE)", 2),
        ("import urllib3\nclass S:\n    ssl_cert_reqs = 'CERT_NONE'\nctx = create_ssl_context(cert_reqs=S.ssl_cert_reqs)", 4),
        ("import urllib3\nclass S:\n    ssl_cert_reqs = 'CERT_NONE'\nhttp = urllib3.PoolManager(cert_reqs=S.ssl_cert_reqs)", 4),
        ("import urllib3\nurllib3.PoolManager(certfile=mine, keyfile=key, cert_reqs='CERT_NONE')", 2),
        (f"{REQUESTS}requests.get('https://acme.io?x=@localhost', verify=False)", 2),
        (f"{REQUESTS}requests.get('https://acme.io#@localhost', verify=False)", 2),
        ("import aiohttp\naiohttp.TCPConnector(ssl=False)", 2),
        ("import aiohttp\naiohttp.TCPConnector(verify_ssl=False)", 2),
        ("import redis\nredis.Redis(host=h, ssl=True, ssl_cert_reqs=None)", 2),
        ("from elasticsearch import Elasticsearch\nElasticsearch(url, verify_certs=False)", 2),
        ("from pymongo import MongoClient\nMongoClient(url, tls=True, tlsAllowInvalidCertificates=True)", 2),
        ("from OpenSSL import SSL\nctx.set_verify(SSL.VERIFY_NONE, callback)", 2),
        ("import os\nos.environ['PYTHONHTTPSVERIFY'] = '0'", 2),
    ],
)
def test_python_checks_turned_off_are_flagged(tmp_path, source, line):
    assert found(py, "app.py", source, tmp_path) == [(line, "high")]


@pytest.mark.parametrize(
    "source, line",
    [
        ("import smtplib\ns = smtplib.SMTP('smtp.gmail.com', 587)\ns.starttls()", 3),
        ("import smtplib\ns.starttls(context=None)", 2),
        ("import smtplib\nwith smtplib.SMTP_SSL('smtp.gmail.com', 465) as s:\n    pass", 2),
        ("import smtplib\nCTX = None\ns = smtplib.SMTP_SSL(h, 465, context=CTX)", 3),
        ("import poplib\np = poplib.POP3_SSL(h, 995, None, None, 30, None)", 2),
        ("import smtplib\ndef send(server):\n    server.starttls()", 3),
        ("import imaplib\nm = imaplib.IMAP4_SSL('imap.gmail.com')", 2),
        ("import poplib\np = poplib.POP3_SSL('pop.gmail.com')", 2),
        ("from ftplib import FTP_TLS\nf = FTP_TLS('ftp.acme.io')", 2),
        ("import ssl\nc = ssl.SSLContext(ssl.PROTOCOL_TLSv1)", 2),
        (f"{SSL}ctx.minimum_version = ssl.TLSVersion.TLSv1_1", 3),
    ],
)
def test_python_unsafe_defaults_and_old_versions_are_medium(tmp_path, source, line):
    assert found(py, "app.py", source, tmp_path) == [(line, "medium")]


def test_python_local_address_is_low(tmp_path):
    calls = [
        "requests.get('https://localhost:8443/', verify=False)",
        "requests.get('https://127.0.0.1', verify=False)",
        "requests.get(url='https://localhost/', verify=False)",
        "requests.request('GET', 'https://me:pw@localhost/', verify=False)",
        "requests.get(URL, verify=False)",
        "smtplib.SMTP_SSL('localhost')",
    ]
    source = "\n".join(["import requests, smtplib", "URL = 'https://localhost'", *calls])
    assert found(py, "app.py", source, tmp_path) == [(line, "low") for line in range(3, 9)]
    assert found(py, "app.py", f"{REQUESTS}requests.get('https://localhost.acme.io', verify=False)", tmp_path) == [(2, "high")]


@pytest.mark.parametrize(
    "source",
    [
        f"{REQUESTS}requests.get(url)\nrequests.get(url, verify=True)\nrequests.get(url, verify='/etc/ca.pem')",
        f"{REQUESTS}def get(url, verify=True):\n    return requests.get(url, verify=verify)",
        f"{REQUESTS}verify = False\nverify = '/etc/ca.pem'\nrequests.get(url, verify=verify)",
        f"{REQUESTS}requests.get(url, **options)",
        "import jwt\njwt.decode(token, verify=False)",
        "dataset.download(verify=False)",
        f"{SSL}ctx.check_hostname = True\nctx.verify_mode = ssl.CERT_REQUIRED\nctx.minimum_version = ssl.TLSVersion.TLSv1_2",
        "import ssl\nc = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)",
        "import ssl\nc = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\nc.check_hostname = False\nc.verify_mode = ssl.CERT_NONE",
        "import ssl\nc = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)\nc.verify_mode = ssl.CERT_NONE",
        "import ssl, uvicorn\nuvicorn.run(app, ssl_certfile=cert, ssl_cert_reqs=ssl.CERT_NONE)",
        "import ssl\nMODE = ssl.CERT_NONE\ncontext = make(certfile=cert, server_side=True, cert_reqs=MODE)",
        "import ssl\nssl.wrap_socket(s, certfile=c, server_side=1, cert_reqs=ssl.CERT_NONE)",
        "import ssl\nSERVER = True\nssl.wrap_socket(s, certfile=c, server_side=SERVER, cert_reqs=ssl.CERT_NONE)",
        "import urllib3\nclass S:\n    ssl_cert_reqs = 'CERT_REQUIRED'\nurllib3.PoolManager(cert_reqs=S.ssl_cert_reqs)",
        "import ssl\nclass C:\n    def __init__(self, ssl_cert_reqs=ssl.CERT_NONE):\n        self.ssl_cert_reqs = ssl_cert_reqs\n"
        "    def load(self):\n        return create_ssl_context(certfile=self.c, cert_reqs=self.ssl_cert_reqs)",
        "import urllib3\nurllib3.PoolManager(cert_reqs='CERT_REQUIRED')\nurllib3.PoolManager(cert_reqs=None)",
        "import ssl\nfrom OpenSSL import SSL\nMODES = {ssl.CERT_NONE: SSL.VERIFY_NONE}",
        "import smtplib, ssl\ns.starttls(context=ssl.create_default_context())\nsmtplib.SMTP_SSL(h, 465, context=ctx)",
        "import smtplib\nsmtplib.SMTP_SSL(h, 465, **options)\nsmtplib.SMTP_SSL(*args)",
        "import poplib, ssl\npoplib.POP3_SSL(h, 995, None, None, 30, ssl.create_default_context())",
        "import smtplib, aiosmtplib\nasync def f(client):\n    await client.starttls()",
        "import smtplib, other\nclient = other.Client()\nclient.starttls()",
        "import smtplib\ndef f(ctx):\n    smtplib.SMTP_SSL(h, 465, context=ctx)",
        "import imaplib\nimaplib.IMAP4_SSL(h, ssl_context=ctx)",
        "import aiosmtplib\nasync def f(client):\n    await client.starttls()",
        "import psycopg\npsycopg.connect(host=h, ssl=False)",
        "# requests.get(url, verify=False)\nTEXT = 'never use verify=False'",
    ],
)
def test_python_look_alikes_are_not_flagged(tmp_path, source):
    assert found(py, "app.py", source, tmp_path) == []


@pytest.mark.parametrize(
    "source",
    [
        "const agent = new https.Agent({ rejectUnauthorized: false });",
        "const options = {'rejectUnauthorized':false};",
        "options.rejectUnauthorized = false;",
        "const pool = new Pool({ connectionString, ssl: { rejectUnauthorized: false } });",
        "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
        "process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = 0;",
        "process.env.NODE_TLS_REJECT_UNAUTHORIZED=\"0\"",
        "request({ url, strictSSL: false });",
        "tls.connect({ checkServerIdentity: () => undefined });",
        "tls.connect({ checkServerIdentity: () => { return null; } });",
        "tls.connect({ checkServerIdentity: (host, cert) => {} });",
        "tls.connect({ checkServerIdentity: function (host, cert) { return undefined; } });",
        "tls.connect({ checkServerIdentity(host, cert) {} });",
        "https.get(url, { rejectUnauthorized: /* development */ false });",
        "const o = { rejectUnauthorized:\u0020\u0020\u0020\u0020\u0020\u0020\u0020\u0020\u0020\u0020\u0020\u0020false };",
        "const o = { 'checkServerIdentity': () => undefined };",
        "o['checkServerIdentity'] = () => undefined;",
        "o.checkServerIdentity = function (host, cert) {};",
        "const o = { checkServerIdentity: function named(h, c) { return undefined; } };",
        "const o = { checkServerIdentity(host: string, cert: PeerCertificate): undefined { return undefined; } };",
        "const o = { checkServerIdentity: (host: string, cert: X): undefined => undefined };",
        "tls.connect({ minVersion: 'TLSv1', rejectUnauthorized: false });",
        "tls.connect({ rejectUnauthorized: false, minVersion: 'TLSv1' });",
        "const url = 'postgres://db.acme.io/app?sslmode=no-verify';",
        "const url = `mysql://db.acme.io/app?sslaccept=accept_invalid_certs`;",
    ],
)
def test_js_checks_turned_off_are_flagged(tmp_path, source):
    assert found(js, "app.ts", source, tmp_path) == [(1, "high")]


@pytest.mark.parametrize(
    "source",
    [
        "https.createServer({ minVersion: 'TLSv1' });",
        "tls.DEFAULT_MIN_VERSION = \"TLSv1.1\";",
        "const o = { secureProtocol: 'TLSv1_method' };",
        "const o = { secureProtocol: 'SSLv3_client_method' };",
    ],
)
def test_js_old_versions_are_medium(tmp_path, source):
    assert found(js, "app.js", source, tmp_path) == [(1, "medium")]


@pytest.mark.parametrize(
    "source",
    [
        "const o = { rejectUnauthorized: true };",
        "const o = { rejectUnauthorized: isProduction };",
        "const o = { rejectUnauthorized: 0 };",
        "const o = { checkServerIdentity: (h: string, c: X): Error => { return new Error('no'); } };",
        "interface O { checkServerIdentity(host: string, cert: X): Error | undefined; }",
        "if (o.rejectUnauthorized === false || o.rejectUnauthorized == false) warn();",
        "const strict = secure ? !!o.rejectUnauthorized : false;",
        "interface Options { rejectUnauthorized?: boolean }",
        "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';",
        "if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') warn();",
        "const o = { minVersion: 'TLSv1.2', maxVersion: 'TLSv1.3', secureProtocol: 'TLSv1_2_method' };",
        "tls.connect({ checkServerIdentity: (h, c) => check(h, c) });",
        "tls.connect({ checkServerIdentity: (h, c) => { return tls.checkServerIdentity(h, c); } });",
        "// rejectUnauthorized: false\n// ?sslmode=no-verify",
        "const help = 'never set rejectUnauthorized: false';",
        "const url = 'postgres://db.acme.io/app?sslmode=verify-full';",
    ],
)
def test_js_look_alikes_are_not_flagged(tmp_path, source):
    assert found(js, "app.ts", source, tmp_path) == []


def test_host_check_is_reported_when_another_context_is_unchecked(tmp_path):
    source = (
        "import ssl\ndef a():\n    ctx = ssl.create_default_context()\n    ctx.check_hostname = False\n"
        "def b():\n    ctx = ssl.create_default_context()\n    ctx.check_hostname = False\n    ctx.verify_mode = ssl.CERT_NONE"
    )
    assert found(py, "app.py", source, tmp_path) == [(4, "high"), (8, "high")]


def test_directly_imported_request_takes_the_address_second(tmp_path):
    source = "from requests import request\nrequest('GET', 'https://localhost/x', verify=False)\nrequest('GET', url, verify=False)"
    assert found(py, "app.py", source, tmp_path) == [(2, "low"), (3, "high")]


def test_old_versions_on_a_server_are_still_reported(tmp_path):
    source = "import ssl\nc = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\nc.verify_mode = ssl.CERT_NONE\nc.minimum_version = ssl.TLSVersion.TLSv1"
    assert found(py, "app.py", source, tmp_path) == [(4, "medium")]


def test_js_reports_each_line_once(tmp_path):
    source = "a({ rejectUnauthorized: false, strictSSL: false });\nb({\n  rejectUnauthorized: false,\n});"
    assert found(js, "app.js", source, tmp_path) == [(1, "high"), (3, "high")]


@pytest.mark.parametrize(
    "script, filename, source",
    [
        (py, "tests/test_api.py", f"{REQUESTS}requests.get(url, verify=False)"),
        (js, "app.test.ts", "const o = { rejectUnauthorized: false };"),
    ],
)
def test_test_files_are_left_out(tmp_path, script, filename, source):
    assert found(script, filename, source, tmp_path) == []


HOSTILE = {
    "open functions": "checkServerIdentity(" * 25_000,
    "open bodies": "checkServerIdentity(a) { return " * 15_000,
    "spaces": "rejectUnauthorized" + " " * 400_000,
    "names": "rejectUnauthorized " * 25_000,
    "spaces in a body": "checkServerIdentity(a) { return" + " " * 400_000,
    "spaces in a type": "checkServerIdentity: (a)" + " " * 400_000,
    "versions": "minVersion: 'TLSv1' " * 25_000,
}


@pytest.mark.parametrize("kind", HOSTILE)
def test_js_hostile_files_stay_fast(kind):
    started = time.perf_counter()
    list(js.ks008_tls_off("a.js", "javascript", HOSTILE[kind]))
    assert time.perf_counter() - started < MAX_SECONDS


def test_python_call_with_many_options_stays_fast():
    options = ", ".join(f"option{n}=None" for n in range(20_000))
    started = time.perf_counter()
    list(py.ks008_tls_off("a.py", "python", f"import ssl\nssl_configure(server_side=True, {options})\n"))
    assert time.perf_counter() - started < MAX_SECONDS
