"""The shipped scripts are built from src/ and must work alone, as Agensi runs them."""

import ast
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import build

SCRIPTS = sorted(build.TARGETS)


def test_shipped_scripts_match_src():
    """CI fails if someone edits src/ (or a shipped script) without rebuilding."""
    for script, target in build.TARGETS.items():
        shipped = (build.OUT / script).read_bytes().decode("utf-8").replace("\r\n", "\n")
        assert shipped == build.build_script(script, target), f"run `python build.py` ({script})"


def test_check_mode_passes_on_a_clean_tree(capsys):
    assert build.main(["--check"]) == 0
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("script", SCRIPTS)
def test_script_stays_under_agensi_size_guideline(script):
    assert (build.OUT / script).stat().st_size < build.MAX_SCRIPT_BYTES


@pytest.mark.parametrize("script", SCRIPTS)
def test_script_uses_only_the_standard_library(script):
    tree = ast.parse((build.OUT / script).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert {name for name in imported if name not in sys.stdlib_module_names} == set()


@pytest.mark.parametrize("script", SCRIPTS)
def test_script_parses_as_python_3_9(script):
    ast.parse((build.OUT / script).read_text(encoding="utf-8"), feature_version=(3, 9))


@pytest.mark.parametrize(
    "script, rule, filename, source",
    [
        ("scan_python.py", "KS001", "auth.py", "import hashlib\nx = hashlib.md5(password)\n"),
        ("scan_python_2.py", "KS002", "auth.py", "import random\notp = random.randint(0, 9)\n"),
        ("scan_python_3.py", "KS003", "crypt.py", "from Crypto.Cipher import DES\nc = DES.new(key)\n"),
        (
            "scan_python_4.py",
            "KS004",
            "crypt.py",
            "from Crypto.Cipher import AES\nc = AES.new(key, AES.MODE_CBC, bytes(16))\n",
        ),
        ("scan_python_5.py", "KS005", "app.py", "import jwt\nt = jwt.encode(claims, 'secret')\n"),
        ("scan_js_4.py", "KS005", "app.js", "const t = jwt.sign(claims, 'secret');\n"),
        ("scan_secrets.py", "KS005", "app.js", "const k = 'AKIA" + "QWERTYUIOP234567';\n"),
        ("scan_python_6.py", "KS006", "app.py", "ok = api_key == API_KEY\n"),
        ("scan_js_5.py", "KS006", "app.js", "const ok = apiKey === API_KEY;\n"),
        ("scan_python_7.py", "KS007", "app.py", "import bcrypt\ns = bcrypt.gensalt(4)\n"),
        ("scan_js_6.py", "KS007", "app.js", "const s = bcrypt.genSaltSync(4);\n"),
        ("scan_python_8.py", "KS008", "app.py", "import requests\nrequests.get(url, verify=False)\n"),
        ("scan_js_7.py", "KS008", "app.js", "const o = { rejectUnauthorized: false };\n"),
        ("scan_python_9.py", "KS009", "app.py", "import jwt\nc = jwt.decode(t, options={'verify_signature': False})\n"),
        ("scan_js_8.py", "KS009", "app.js", "jwt.verify(t, k, { algorithms: ['none'] });\n"),
        ("scan_python_3.py", "KS010", "keys.py", "from Crypto.PublicKey import RSA\nk = RSA.generate(1024)\n"),
        ("scan_js_9.py", "KS010", "keys.js", "generateKeyPairSync('rsa', { modulusLength: 1024 });\n"),
        ("scan_js_3.py", "KS004", "crypt.js", "const c = createCipheriv(a, k, Buffer.alloc(16));\n"),
        ("scan_js.py", "KS003", "crypt.js", "const c = createCipheriv('rc4', key, '');\n"),
        ("scan_js.py", "KS001", "auth.js", "const h = md5(password);\n"),
        ("scan_js_2.py", "KS002", "auth.js", "const token = Math.random();\n"),
    ],
)
def test_script_runs_alone_from_a_temporary_file(tmp_path, script, rule, filename, source):
    """Copy one script into an empty folder and run it in isolated mode (-I), like
    Agensi does: it must not need src/, the other script or anything installed."""
    alone = tmp_path / "alone"
    alone.mkdir()
    shutil.copy(build.OUT / script, alone / "tmp_skill_script.py")
    project = tmp_path / "project"
    project.mkdir()
    (project / filename).write_text(source, encoding="utf-8")
    (project / "other.txt").write_text("not code", encoding="utf-8")
    completed = subprocess.run(
        [sys.executable, "-I", str(alone / "tmp_skill_script.py"), str(project), "--format", "json"],
        capture_output=True, text=True, cwd=alone, timeout=60,
    )
    assert completed.returncode == 1, completed.stderr
    report = json.loads(completed.stdout)
    assert report["scanner"] == script
    assert [(f["rule"], f["path"]) for f in report["findings"]] == [(rule, filename)]
    assert completed.stderr == ""


def test_build_rejects_third_party_imports(tmp_path, monkeypatch):
    (tmp_path / "bad.py").write_text('"""x"""\nimport requests\n', encoding="utf-8")
    monkeypatch.setattr(build, "SRC", tmp_path)
    with pytest.raises(build.BuildError, match="not in the standard library"):
        build.split_module("bad")


def test_build_rejects_clashing_names(tmp_path, monkeypatch):
    (tmp_path / "one.py").write_text("LIMIT = 1\n", encoding="utf-8")
    (tmp_path / "two.py").write_text("LIMIT = 2\n", encoding="utf-8")
    monkeypatch.setattr(build, "SRC", tmp_path)
    with pytest.raises(build.BuildError, match="'LIMIT' is defined in both one and two"):
        build.check_unique_names("scan_x.py", ["one", "two"])


def test_build_drops_docstrings_src_imports_and_comments(tmp_path, monkeypatch):
    (tmp_path / "core.py").write_text("X = 1\n", encoding="utf-8")
    (tmp_path / "mod.py").write_text(
        '"""Module docstring."""\n\nimport re\nfrom core import X\n\n# a comment\nY = X  # why\nT = """\n# text\n"""\nU = "# not a comment"  # one\n\n\ndef f():\n    # inside\n    return 1\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(build, "SRC", tmp_path)
    plain, froms, body = build.split_module("mod")
    assert plain == {"import re"}
    assert froms == {}
    assert body == 'Y = X\nT = """\n# text\n"""\nU = "# not a comment"\n\n\ndef f():\n    return 1'


def test_build_drops_function_docstrings_but_keeps_the_code(tmp_path, monkeypatch):
    source = (
        'def f(x):\n    """One.\n\n    Two.\n    """\n    # why\n    return x\n\n\n'
        'def g():\n    """Only a docstring."""\n\n\n'
        'def h():\n    """One line."""; return 1\n'
    )
    (tmp_path / "mod.py").write_text(source, encoding="utf-8")
    monkeypatch.setattr(build, "SRC", tmp_path)
    _, _, body = build.split_module("mod")
    assert body == (
        'def f(x):\n    return x\n\n\n'
        'def g():\n    """Only a docstring."""\n\n\n'
        'def h():\n    """One line."""; return 1'
    )


def test_every_src_module_is_shipped():
    used = {name for target in build.TARGETS.values() for name in target["modules"]}
    assert used == {p.stem for p in build.SRC.glob("*.py")}


def test_build_rejects_aliased_src_imports(tmp_path, monkeypatch):
    (tmp_path / "names.py").write_text("def mentions_password(s):\n    return s\n", encoding="utf-8")
    (tmp_path / "rule.py").write_text("from names import mentions_password as mp\nx = mp\n", encoding="utf-8")
    monkeypatch.setattr(build, "SRC", tmp_path)
    with pytest.raises(build.BuildError, match="without 'as'"):
        build.split_module("rule")


@pytest.mark.parametrize(
    "first",
    ["LIMIT, OTHER = (1, 2)\n", "[LIMIT, *REST] = [1, 2]\n", "LIMIT: int = 1\n", "(A, (B, LIMIT)) = 1, (2, 3)\n"],
)
def test_build_rejects_clashes_hidden_in_unpacking(tmp_path, monkeypatch, first):
    (tmp_path / "one.py").write_text(first, encoding="utf-8")
    (tmp_path / "two.py").write_text("LIMIT = 3\n", encoding="utf-8")
    monkeypatch.setattr(build, "SRC", tmp_path)
    with pytest.raises(build.BuildError, match="'LIMIT' is defined in both"):
        build.check_unique_names("scan_x.py", ["one", "two"])


def test_check_counts_the_bytes_on_disk(tmp_path, monkeypatch, capsys):
    """A script under the limit with LF can go over it with CRLF line endings."""
    monkeypatch.setattr(build, "OUT", tmp_path)
    for script, target in build.TARGETS.items():
        text = build.build_script(script, target)
        (tmp_path / script).write_bytes(text.replace("\n", "\r\n").encode("utf-8"))
    lf_size = max(len(build.build_script(s, t).encode("utf-8")) for s, t in build.TARGETS.items())
    monkeypatch.setattr(build, "MAX_SCRIPT_BYTES", lf_size + 1)
    assert build.main(["--check"]) == 1
    assert "on disk" in capsys.readouterr().err


def test_build_rejects_a_definition_that_shadows_another_modules_import(tmp_path, monkeypatch):
    (tmp_path / "core.py").write_text("import re\nX = re.compile('x')\n", encoding="utf-8")
    (tmp_path / "rule.py").write_text("def re(text):\n    return text\n", encoding="utf-8")
    monkeypatch.setattr(build, "SRC", tmp_path)
    with pytest.raises(build.BuildError, match="'re' is defined in both core and rule"):
        build.check_unique_names("scan_x.py", ["core", "rule"])


def test_build_accepts_the_same_import_in_two_modules(tmp_path, monkeypatch):
    (tmp_path / "one.py").write_text("import re\nfrom typing import Iterator\n", encoding="utf-8")
    (tmp_path / "two.py").write_text("import re\nfrom typing import Iterator\n", encoding="utf-8")
    monkeypatch.setattr(build, "SRC", tmp_path)
    build.check_unique_names("scan_x.py", ["one", "two"])


def test_build_rejects_two_different_imports_under_one_name(tmp_path, monkeypatch):
    (tmp_path / "one.py").write_text("from os import path\n", encoding="utf-8")
    (tmp_path / "two.py").write_text("from sys import path\n", encoding="utf-8")
    monkeypatch.setattr(build, "SRC", tmp_path)
    with pytest.raises(build.BuildError, match="'path' is defined in both"):
        build.check_unique_names("scan_x.py", ["one", "two"])


def test_build_compares_every_binding_of_a_name(tmp_path, monkeypatch):
    """one.py imports re and then shadows it; two.py imports re too."""
    (tmp_path / "one.py").write_text("import re\n\ndef re(text):\n    return text\n", encoding="utf-8")
    (tmp_path / "two.py").write_text("import re\nX = re.compile('x')\n", encoding="utf-8")
    monkeypatch.setattr(build, "SRC", tmp_path)
    with pytest.raises(build.BuildError, match="'re' is defined in both one and two"):
        build.check_unique_names("scan_x.py", ["one", "two"])


def test_build_accepts_imports_that_bind_the_same_package(tmp_path, monkeypatch):
    (tmp_path / "one.py").write_text("import os\n", encoding="utf-8")
    (tmp_path / "two.py").write_text("import os.path\n", encoding="utf-8")
    monkeypatch.setattr(build, "SRC", tmp_path)
    build.check_unique_names("scan_x.py", ["one", "two"])


def test_build_rejects_an_alias_that_binds_a_submodule_to_a_package_name(tmp_path, monkeypatch):
    (tmp_path / "one.py").write_text("import os.path\n", encoding="utf-8")
    (tmp_path / "two.py").write_text("import os.path as os\n", encoding="utf-8")
    monkeypatch.setattr(build, "SRC", tmp_path)
    with pytest.raises(build.BuildError, match="'os' is defined in both"):
        build.check_unique_names("scan_x.py", ["one", "two"])


def test_build_accepts_two_spellings_of_the_same_import(tmp_path, monkeypatch):
    (tmp_path / "one.py").write_text("import os.path as path\n", encoding="utf-8")
    (tmp_path / "two.py").write_text("from os import path\n", encoding="utf-8")
    monkeypatch.setattr(build, "SRC", tmp_path)
    build.check_unique_names("scan_x.py", ["one", "two"])
    build.check_unique_names("scan_x.py", ["two", "one"])


@pytest.mark.parametrize(
    "statement",
    [
        "if True:\n    LIMIT = 1\n",
        "try:\n    import re\nexcept ImportError:\n    re = None\n",
        "for LIMIT in range(1):\n    pass\n",
    ],
)
def test_build_rejects_compound_statements_at_module_level(tmp_path, monkeypatch, statement):
    (tmp_path / "one.py").write_text(statement, encoding="utf-8")
    monkeypatch.setattr(build, "SRC", tmp_path)
    with pytest.raises(build.BuildError, match="only imports, definitions and plain assignments"):
        build.check_unique_names("scan_x.py", ["one"])


@pytest.mark.parametrize(
    "source",
    [
        "VALUE = (LIMIT := 1)\n",
        "def f(x=(LIMIT := 1)):\n    return x\n",
        "def f(items):\n    return [y for x in items if (y := x)]\n",
    ],
)
def test_build_rejects_assignment_expressions(tmp_path, monkeypatch, source):
    (tmp_path / "one.py").write_text(source, encoding="utf-8")
    monkeypatch.setattr(build, "SRC", tmp_path)
    with pytest.raises(build.BuildError, match="':=' is not allowed"):
        build.check_unique_names("scan_x.py", ["one"])
