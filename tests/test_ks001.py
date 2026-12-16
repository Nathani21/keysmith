"""KS001: fast hashes (MD5, SHA-1, SHA-2, SHA-3, BLAKE2) applied to passwords."""

from pathlib import Path

import pytest

import scan


def ks001(tmp_path: Path, filename: str, source: str) -> list:
    """Scan one file with KS001 only and return (line, algorithm) pairs."""
    (tmp_path / filename).write_text(source, encoding="utf-8")
    result = scan.scan_path(tmp_path / filename, rules=[scan.ks001_weak_password_hashing])
    return [(f.line, f.message.split("(")[1].split(")")[0]) for f in result.findings]


# --- Python: vulnerable ----------------------------------------------------------

@pytest.mark.parametrize(
    "source, expected",
    [
        ("import hashlib\nh = hashlib.md5(password.encode()).hexdigest()\n", [(2, "md5")]),
        ("from hashlib import sha256 as h\nx = h(user.password.encode())\n", [(2, "sha256")]),
        ("import hashlib as hl\nx = hl.sha1(pwd)\n", [(2, "sha1")]),
        ("import hashlib\nx = hashlib.new('SHA-256', new_password.encode())\n", [(2, "sha256")]),
        ("import hashlib\nx = hashlib.sha512(request.form['password'].encode())\n", [(2, "sha512")]),
        ("import hashlib\nx = hashlib.sha256(salt + passwd)\n", [(2, "sha256")]),
        ("import hashlib\nx = hashlib.sha256(data=userPassword)\n", [(2, "sha256")]),
        ("from Crypto.Hash import MD5\nx = MD5.new(password)\n", [(2, "md5")]),
        (
            "import hashlib\nh = hashlib.sha256()\nh.update(salt)\nh.update(password.encode())\n",
            [(4, "sha256")],
        ),
    ],
)
def test_python_weak_password_hashes_are_flagged(tmp_path, source, expected):
    assert ks001(tmp_path, "auth.py", source) == expected


# --- Python: safe look-alikes ----------------------------------------------------

@pytest.mark.parametrize(
    "source",
    [
        "import hashlib\nx = hashlib.sha256(file_bytes).hexdigest()\n",
        "import hashlib\nx = hashlib.pbkdf2_hmac('sha256', password, salt, 600_000)\n",
        "import hashlib\nx = hashlib.sha256(reset_token.encode())\n",
        "import hashlib\nx = hashlib.sha256(password_reset_token.encode())\n",
        "import hashlib\nx = hashlib.md5(passport_number.encode())\n",
        "import hashlib\nx = hashlib.md5(bypass_flag)\n",
        "settings = {}\nsettings.update(password=new_password)\n",
        "import hashlib\n# x = hashlib.md5(password)\n",
        "doc = 'never call hashlib.md5(password)'\n",
        "def md5(password):\n    return password\nx = md5(password)\n",
        "import argon2\nx = argon2.PasswordHasher().hash(password)\n",
    ],
)
def test_python_safe_code_is_not_flagged(tmp_path, source):
    assert ks001(tmp_path, "safe.py", source) == []


def test_python_file_that_does_not_parse_is_skipped_not_scanned(tmp_path):
    (tmp_path / "old.py").write_text("print 'python 2'\n", encoding="utf-8")
    result = scan.scan_path(tmp_path)
    assert result.files_scanned == 0
    assert result.skipped == [{"path": "old.py", "reason": "not valid Python 3 (line 1)"}]


# --- JavaScript / TypeScript: vulnerable -------------------------------------------

@pytest.mark.parametrize(
    "filename, source, expected",
    [
        ("a.js", "const h = crypto.createHash('md5').update(password).digest('hex');\n", [(1, "md5")]),
        (
            "b.js",
            "const h = crypto\n  .createHash(\"sha256\")\n  .update(req.body.password)\n  .digest('hex');\n",
            [(2, "sha256")],
        ),
        ("c.ts", "const h: string = CryptoJS.SHA256(userPassword).toString();\n", [(1, "sha256")]),
        ("d.js", "import md5 from 'md5';\nconst h = md5(pwd);\n", [(2, "md5")]),
        (
            "e.ts",
            "const d = await crypto.subtle.digest('SHA-256', encoder.encode(password));\n",
            [(1, "sha256")],
        ),
    ],
)
def test_js_weak_password_hashes_are_flagged(tmp_path, filename, source, expected):
    assert ks001(tmp_path, filename, source) == expected


# --- JavaScript / TypeScript: safe look-alikes -------------------------------------

@pytest.mark.parametrize(
    "source",
    [
        "const h = crypto.createHash('sha256').update(fileBuffer).digest('hex');\n",
        "const h = crypto.createHash('sha256').update(resetToken).digest('hex');\n",
        "const h = await bcrypt.hash(password, 12);\n",
        "const h = await argon2.hash(password);\n",
        "const etag = md5(body);\n",
        "const d = await crypto.subtle.digest('SHA-256', fileData);\n",
    ],
)
def test_js_safe_code_is_not_flagged(tmp_path, source):
    assert ks001(tmp_path, "safe.js", source) == []


# --- Shared behaviour ----------------------------------------------------------------

@pytest.mark.parametrize(
    "identifier, expected",
    [
        ("password", True),
        ("new_password", True),
        ("userPassword", True),
        ("pwd", True),
        ("PASSWORD", True),
        ("passport", False),
        ("bypass", False),
        ("compass", False),
        ("password_reset_token", False),
        ("passwordMinLength", False),
    ],
)
def test_is_password_name(identifier, expected):
    assert scan.is_password_name(identifier) is expected


def test_finding_fields(tmp_path):
    (tmp_path / "auth.py").write_text("import hashlib\nx = hashlib.md5(password)\n", encoding="utf-8")
    finding = scan.scan_path(tmp_path).findings[0]
    assert finding.rule == "KS001"
    assert finding.severity == "high"
    assert finding.path == "auth.py"
    assert "Argon2id" in finding.message
    assert finding.snippet == "x = hashlib.md5(password)"


def test_long_snippets_are_cut(tmp_path):
    line = "x = hashlib.md5(password)  # " + "y" * 200
    (tmp_path / "a.py").write_text("import hashlib\n" + line + "\n", encoding="utf-8")
    snippet = scan.scan_path(tmp_path).findings[0].snippet
    assert len(snippet) == scan.MAX_SNIPPET
    assert snippet.endswith("...")


def test_rules_are_registered_in_id_order():
    ids = [r.rule_id for r in scan.RULES]
    assert ids == sorted(ids)
    assert "KS001" in ids
