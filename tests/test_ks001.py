"""KS001: fast hashes (MD5, SHA-1, SHA-2, SHA-3, BLAKE2) applied to passwords."""

import time
from pathlib import Path

import pytest

import scan_js
import scan_python as scan
from speed import MAX_SECONDS


def ks001(tmp_path: Path, filename: str, source: str) -> list:
    """Scan one file with KS001 only and return (line, algorithm) pairs."""
    (tmp_path / filename).write_text(source, encoding="utf-8")
    script = scan if filename.endswith(".py") else scan_js
    result = script.scan_path(tmp_path / filename, rules=[script.ks001_weak_password_hashing])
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


@pytest.mark.parametrize("script", [scan, scan_js])
def test_rules_are_registered_in_id_order(script):
    ids = [r.rule_id for r in script.RULES]
    assert ids == sorted(ids)
    assert "KS001" in ids


# --- Review follow-ups (PR #6) -------------------------------------------------------

@pytest.mark.parametrize(
    "source, expected",
    [
        ("from hashlib import new as make_hash\nx = make_hash('sha256', password)\n", [(2, "sha256")]),
        ("from hashlib import new\nx = new('md5', password)\n", [(2, "md5")]),
        ("import hashlib\nx = hashlib.new(name='sha256', data=password)\n", [(2, "sha256")]),
        (
            "import hashlib\ndef f(password):\n    h = hashlib.sha256()\n    h.update(password)\n",
            [(4, "sha256")],
        ),
    ],
)
def test_python_hashlib_new_and_scoped_forms_are_flagged(tmp_path, source, expected):
    assert ks001(tmp_path, "auth.py", source) == expected


@pytest.mark.parametrize(
    "source",
    [
        # h stops being a hash object once it is reassigned
        "import hashlib\nh = hashlib.sha256(); h = set(); h.update(password)\n",
        # a hash object in one function says nothing about h in another
        "import hashlib\ndef a():\n    h = hashlib.sha256()\n    return h\n"
        "def b(password):\n    h = {}\n    h.update(password=password)\n",
        "import hashlib\ndef a():\n    h = hashlib.sha256()\n    return h\n"
        "def b(h, password):\n    h.update(password)\n",
        # a parameter shadows the imported hash function
        "from hashlib import sha256\ndef f(sha256, password):\n    return sha256(password)\n",
        # a later import replaces the hash name
        "from hashlib import md5\nfrom mylib import md5\nx = md5(password)\n",
        # hashlib.new with a non-literal or slow algorithm
        "import hashlib\nx = hashlib.new(algo, password)\n",
    ],
)
def test_python_rebound_and_shadowed_names_are_not_flagged(tmp_path, source):
    assert ks001(tmp_path, "safe.py", source) == []


def test_very_long_expressions_do_not_crash_the_scan(tmp_path):
    operands = " + ".join(["part"] * 1500 + ["password"])
    source = f"import hashlib\nx = hashlib.sha256({operands})\n"
    (tmp_path / "long.py").write_text(source, encoding="utf-8")
    result = scan.scan_path(tmp_path)
    assert [(f.rule, f.line) for f in result.findings] == [("KS001", 2)]


def test_a_rule_hitting_the_recursion_limit_is_reported_not_fatal(tmp_path, monkeypatch):
    def deep_rule(name, language, text):
        raise RecursionError

    deep_rule.rule_id = "KS999"
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    result = scan.scan_path(tmp_path, rules=[deep_rule])
    assert result.files_scanned == 1
    assert result.skipped == [{"path": "a.py", "reason": "KS999: code too deeply nested to analyse"}]


def test_a_failing_rule_never_stops_the_scan(tmp_path):
    def broken_rule(name, language, text):
        yield scan.Finding("KS999", "low", name, 1, "found before the failure", "")
        raise AttributeError("a bug in the rule")

    def good_rule(name, language, text):
        yield scan.Finding("KS998", "low", name, 1, "found", "")

    broken_rule.rule_id = "KS999"
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("x = 1\n", encoding="utf-8")
    result = scan.scan_path(tmp_path, rules=[broken_rule, good_rule])
    assert [(f.path, f.rule) for f in result.findings if f.rule == "KS998"] == [("a.py", "KS998"), ("b.py", "KS998")]
    assert result.skipped == [
        {"path": name, "reason": "KS999: check failed (AttributeError)"} for name in ("a.py", "b.py")
    ]


@pytest.mark.parametrize(
    "source, expected",
    [
        (
            "const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(password));\n",
            [(1, "sha256")],
        ),
        ("const h = md5(getSalt() + password);\n", [(1, "md5")]),
        ("const h = md5(')' + password);\n", [(1, "md5")]),
        (
            "const h = crypto.createHash('sha1').update(String(user.id) + password).digest('hex');\n",
            [(1, "sha1")],
        ),
    ],
)
def test_js_nested_calls_inside_arguments_are_read_fully(tmp_path, source, expected):
    assert ks001(tmp_path, "a.js", source) == expected


def test_js_arguments_stop_at_the_matching_parenthesis(tmp_path):
    source = "const h = md5(body); login(password);\n"
    assert ks001(tmp_path, "a.js", source) == []


@pytest.mark.parametrize(
    "source, expected",
    [
        ("import hashlib\nx = hashlib.new('sha3-256', password)\n", [(2, "sha3_256")]),
        ("import hashlib\nx = hashlib.new(name='SHA3-512', data=password)\n", [(2, "sha3_512")]),
        ("from hashlib import new\nx = new('sha3_256', password)\n", [(2, "sha3_256")]),
        ("import hashlib\nx = hashlib.new('SHA-1', password)\n", [(2, "sha1")]),
        # an annotation without a value does not rebind h
        ("import hashlib\nh = hashlib.sha256()\nh: object\nh.update(password)\n", [(4, "sha256")]),
        # an annotated assignment creates a hash object like a plain one
        ("import hashlib\nh: object = hashlib.sha256()\nh.update(password)\n", [(3, "sha256")]),
        # names read inside a subscript target are not reassigned
        (
            "import hashlib\ncache = {}\ncache[hashlib.sha256(b'x').digest()] = 1\n"
            "y = hashlib.sha256(password)\n",
            [(4, "sha256")],
        ),
        # walrus creates a hash object too
        ("import hashlib\nif (h := hashlib.md5()):\n    h.update(password)\n", [(3, "md5")]),
    ],
)
def test_python_review_round_two_forms_are_flagged(tmp_path, source, expected):
    assert ks001(tmp_path, "auth.py", source) == expected


@pytest.mark.parametrize(
    "source",
    [
        # tuple unpacking still rebinds every name in it
        "import hashlib\nh = hashlib.sha256()\nh, k = {}, 1\nh.update(password=password)\n",
    ],
)
def test_python_unpacking_still_rebinds(tmp_path, source):
    assert ks001(tmp_path, "safe.py", source) == []


def test_many_findings_in_one_file_stay_fast():
    """Times the rule itself, not the disk: antivirus software (Windows Defender)
    can spend many seconds inspecting a freshly written .js file on first read."""
    import time

    text = "const h = md5(password);\n" * 20_000
    started = time.perf_counter()
    findings = list(scan_js.ks001_weak_password_hashing("big.js", "javascript", text))
    elapsed = time.perf_counter() - started
    assert len(findings) == 20_000
    assert elapsed < MAX_SECONDS


# --- Loops (deferred from PR #6) --------------------------------------------------------

@pytest.mark.parametrize(
    "source, expected",
    [
        # zero passes leave h as the hash object
        ("import hashlib\nh = hashlib.sha256()\nfor h in []:\n    pass\nh.update(password)\n", [(5, "sha256")]),
        # a hash made inside the loop body is tracked in the body
        ("import hashlib\nfor user in users:\n    h = hashlib.md5()\n    h.update(user.password)\n", [(4, "md5")]),
        # the iterable is evaluated before the target is rebound
        ("import hashlib\nh = hashlib.sha1()\nfor h in [h.update(password)]:\n    pass\n", [(3, "sha1")]),
    ],
)
def test_python_loops_are_followed(tmp_path, source, expected):
    assert ks001(tmp_path, "auth.py", source) == expected


@pytest.mark.parametrize(
    "source",
    [
        # inside the body, h is the loop variable, not the old hash object
        "import hashlib\nh = hashlib.sha256()\nfor h in forms:\n    h.update(password)\n",
        "import hashlib\nh = hashlib.sha256()\nfor i, (h, k) in enumerate(pairs):\n    h.update(password)\n",
        # a loop variable named like an imported hash function shadows it in the body
        "from hashlib import md5\nfor md5 in helpers:\n    md5(password)\n",
    ],
)
def test_python_loop_variables_are_not_flagged(tmp_path, source):
    assert ks001(tmp_path, "safe.py", source) == []


@pytest.mark.parametrize(
    "source, expected",
    [
        # nested loops ending at the same place close from the inside out
        (
            "import hashlib\nh = hashlib.sha256()\nfor h in [None]:\n    h = hashlib.md5()\n"
            "    for h in []:\n        pass\nh.update(password)\n",
            [(7, "md5")],
        ),
        # else runs after zero passes, with the old binding
        (
            "import hashlib\nh = hashlib.sha256()\nfor h in []:\n    pass\nelse:\n    h.update(password)\n",
            [(6, "sha256")],
        ),
        # a target that repeats a name keeps the binding from before the loop
        ("import hashlib\nh = hashlib.sha256()\nfor h, h in []:\n    pass\nh.update(password)\n", [(5, "sha256")]),
        # a comprehension over another name still uses the outer hash object
        ("import hashlib\nh = hashlib.md5()\n[h.update(password) for _ in items]\n", [(3, "md5")]),
        # the first iterable is evaluated outside the comprehension
        ("import hashlib\nh = hashlib.md5()\n[h for h in [h.update(password)]]\n", [(3, "md5")]),
        # the comprehension variable is gone afterwards
        ("import hashlib\nh = hashlib.md5()\n[h for h in forms]\nh.update(password)\n", [(4, "md5")]),
    ],
)
def test_python_nested_loops_else_and_comprehensions(tmp_path, source, expected):
    assert ks001(tmp_path, "auth.py", source) == expected


@pytest.mark.parametrize(
    "source",
    [
        # the body rebinds h to something else, so the old hash does not come back
        "import hashlib\nh = hashlib.sha256()\nfor h in [None]:\n    h = set()\nh.update(password)\n",
        "from hashlib import md5\nfor md5 in [None]:\n    md5 = str\nmd5(password)\n",
        # comprehension variables hide the outer hash object
        "import hashlib\nh = hashlib.sha256()\n[h.update(password) for h in forms]\n",
        "import hashlib\nh = hashlib.sha256()\n{k: h.update(password) for k, h in forms}\n",
        "import hashlib\nh = hashlib.sha256()\n[x for h in forms for x in h.update(password)]\n",
        "from hashlib import md5\n[md5(password) for md5 in helpers]\n",
        # with ... as h rebinds h
        "import hashlib\nh = hashlib.sha256()\nwith form() as h:\n    h.update(password)\n",
    ],
)
def test_python_rebound_in_loops_and_comprehensions_is_not_flagged(tmp_path, source):
    assert ks001(tmp_path, "safe.py", source) == []


@pytest.mark.parametrize(
    "source",
    [
        # def and class rebind a name, inside a loop or not
        "from hashlib import md5\nfor md5 in [None]:\n    def md5(v):\n        return v\nmd5(password)\n",
        "from hashlib import md5\nfor md5 in [None]:\n    class md5:\n        pass\nmd5(password)\n",
        "from hashlib import md5\nasync def md5(v):\n    return v\nmd5(password)\n",
        # a module-level def or assignment also replaces the import inside functions
        "from hashlib import md5\ndef md5(v):\n    return v\ndef f(password):\n    return md5(password)\n",
        "from hashlib import md5\nmd5 = str\ndef f(password):\n    return md5(password)\n",
        # except ... as h and del h end a binding
        "import hashlib\nh = hashlib.md5()\ntry:\n    go()\nexcept E as h:\n    h.update(password)\n",
        "import hashlib\nh = hashlib.md5()\ndel h\nh.update(password)\n",
    ],
)
def test_python_declarations_except_and_del_end_a_binding(tmp_path, source):
    assert ks001(tmp_path, "safe.py", source) == []


def test_python_zero_pass_binding_survives_an_unrelated_def(tmp_path):
    source = "from hashlib import md5\nfor md5 in []:\n    def other(v):\n        return v\nmd5(password)\n"
    assert ks001(tmp_path, "auth.py", source) == [(5, "md5")]


def test_many_updates_in_one_comprehension_stay_fast():
    import time

    n = 4000
    text = "import hashlib\n" + "".join(f"h{i} = hashlib.md5()\n" for i in range(n))
    text += "[(" + ",".join(f"h{i}.update(password)" for i in range(n)) + ") for _ in items]\n"
    started = time.perf_counter()
    findings = list(scan.ks001_weak_password_hashing("big.py", "python", text))
    elapsed = time.perf_counter() - started
    assert len(findings) == n
    assert elapsed < MAX_SECONDS


def test_every_pycryptodome_sha3_module_is_flagged(tmp_path):
    source = "from Crypto.Hash import SHA3_224, SHA3_384\nSHA3_224.new(password)\nSHA3_384.new(password)\n"
    assert ks001(tmp_path, "auth.py", source) == [(2, "sha3_224"), (3, "sha3_384")]


@pytest.mark.parametrize(
    "source, expected",
    [
        # defaults, decorators and bases run before the name is replaced, outside the new scope
        ("from hashlib import md5\ndef md5(digest=md5(password)):\n    return digest\n", [(2, "md5")]),
        ("from hashlib import md5\ndef md5(*, digest=md5(password)):\n    return digest\n", [(2, "md5")]),
        ("from hashlib import md5\n@register(md5(password))\ndef md5(v):\n    return v\n", [(2, "md5")]),
        ("from hashlib import md5\nclass md5(make(md5(password))):\n    pass\n", [(2, "md5")]),
        ("from hashlib import md5\nf = lambda digest=md5(password): digest\n", [(2, "md5")]),
        # a parameter hides the import in the body, not in the defaults
        ("from hashlib import md5\ndef f(md5=md5(password)):\n    return md5(password)\n", [(2, "md5")]),
        # a default inside a function sees that function's names
        (
            "import hashlib\ndef f(password):\n    h = hashlib.md5()\n"
            "    def g(x=h.update(password)):\n        return x\n",
            [(4, "md5")],
        ),
        ("from hashlib import md5\nf = lambda password: md5(password)\n", [(2, "md5")]),
    ],
)
def test_python_definition_time_expressions(tmp_path, source, expected):
    assert ks001(tmp_path, "auth.py", source) == expected


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r", "\n\x0c"])
def test_snippets_match_the_line_whatever_the_line_endings(tmp_path, newline):
    source = f"import hashlib{newline}x = 1{newline}hashlib.md5(password){newline}"
    (tmp_path / "a.py").write_bytes(source.encode("utf-8"))
    finding = scan.scan_path(tmp_path).findings[0]
    assert (finding.line, finding.snippet) == (3, "hashlib.md5(password)")


def test_many_declarations_stay_fast():
    import time

    text = "".join(f"def f{i}():\n    pass\n" for i in range(24_000))
    started = time.perf_counter()
    assert list(scan.ks001_weak_password_hashing("big.py", "python", text)) == []
    assert time.perf_counter() - started < MAX_SECONDS


@pytest.mark.parametrize(
    "source, line",
    [
        ("const h = crypto.createHash('sha256');\nh.update(salt);\nh.update(password);", 1),
        ("let hash = createHash('md5')\nhash.update(user.password)", 1),
        ("createHash('sha256').update(salt).update(password).digest('hex')", 1),
        ("const h =\n createHash('sha256').update(password);\nh.update(password);", 2),
        ("const h = createHash('md5');\nconst f = (h) => h.update(file);\nh.update(password);", 1),
        ("let h;\nif (old) { h = createHash('md5'); }\nh.update(password);", 2),
        ("function f(password) {\n  { var h = createHash('md5'); }\n  h.update(password);\n}", 2),
        ("function f(password) {\n  if (old) { var h = createHash('md5'); }\n  h.update(password);\n}", 2),
        ("function f(password) {\n  { var h = createHash('md5'); }\n  function helper() {}\n  h.update(password);\n}", 2),
        ("const h: Hash = createHash('md5');\nif (salt) { h.update(salt); }\nh.update(password);", 1),
        ("const h = createHash('sha256');\nh.update(file);\nconst x = 1;\nconst g = createHash('md5');\ng.update(pwd);", 4),
    ],
)
def test_js_hash_updated_later_is_flagged(tmp_path, source, line):
    findings = ks001(tmp_path, "app.js", source + "\n")
    assert [found[0] for found in findings] == [line]


@pytest.mark.parametrize(
    "source",
    [
        "const h = createHash('sha256');\nh.update(file);\nother.update(password);",
        "const h = createHash('sha256');\nh.update(file);\nh = createHmac('sha256', k);\nh.digest(password);",
        "createHash('sha256').update(file).digest('hex'); db.update(password)",
        "db.update(password);\nconst db = createHash('md5');",
        "let h = createHash('sha256');\nh.update(file);\nh = createHmac('sha256', key);\nh.update(password);",
        "function checksum(file) {\n  const h = createHash('sha256');\n  h.update(file);\n}\nfunction updateUser(h, password) {\n  h.update(password);\n}",
        "const h = createHash('sha256');\nh.update(file);\nconst save = (h, password) => h.update(password);",
        "function a() { const h = createHash('md5'); h.update(file); }\nh.update(password);",
        "function a() { var h = createHash('md5'); h.update(file); }\nh.update(password);",
        "const h = createHmac('sha256', key);\nconst sum = file => {\n  var h = createHash('sha256');\n  h.update(file);\n};\nh.update(password);",
    ],
)
def test_js_other_updates_are_not_flagged(tmp_path, source):
    assert ks001(tmp_path, "app.js", source + "\n") == []


def test_js_many_open_hash_calls_stay_fast():
    started = time.perf_counter()
    with pytest.raises(scan_js.TooManyHashCalls):
        list(scan_js.ks001_weak_password_hashing("a.js", "javascript", "createHash('md5').update(" * 36_000))
    assert time.perf_counter() - started < MAX_SECONDS


def test_js_file_with_too_many_hash_calls_is_listed_as_skipped(tmp_path):
    unit = "sha256(" * 4 + repr("a" * 1400) + ")" * 4 + ";\n"
    (tmp_path / "a.js").write_text("md5(password);\n" + unit * 600 + "md5(password);\n", encoding="utf-8")
    result = scan_js.scan_path(tmp_path)
    assert [found.line for found in result.findings if found.rule == "KS001"] == [1]
    assert result.skipped == [{"path": "a.js", "reason": "KS001: check failed (TooManyHashCalls)"}]


def test_js_hashes_past_the_limit_are_reported_as_skipped(tmp_path):
    source = "".join(f"const h{n} = createHash('md5');\n" for n in range(1000)) + "const g = createHash('md5'); g.update(password);\n"
    (tmp_path / "a.js").write_text(source, encoding="utf-8")
    assert scan_js.scan_path(tmp_path).skipped == [{"path": "a.js", "reason": "KS001: check failed (TooManyHashCalls)"}]


@pytest.mark.parametrize(
    "source",
    [
        "".join(f"function f{n}(h){{h=createHash('md5')}}" for n in range(990)),
        "h = createHash('md5');" + "function f(h){" * 60_000,
        "h = createHash('md5');" + "(h) => (" * 100_000,
        "h = createHash('md5');" + "{" * 800_000,
    ],
    ids=["one parameter", "open functions", "open arrows", "open braces"],
)
def test_js_many_functions_stay_fast(source):
    started = time.perf_counter()
    list(scan_js.ks001_weak_password_hashing("a.js", "javascript", source))
    assert time.perf_counter() - started < MAX_SECONDS
