import ast
import json
import os
import sys
from pathlib import Path

import pytest

import scan


def write(path: Path, text: str = "x = 1\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def fake_rule(name, language, text):
    """Flags every line containing FLAG, so tests can check the plumbing."""
    for number, line in enumerate(text.splitlines(), start=1):
        if "FLAG" in line:
            yield scan.Finding("KS000", "low", name, number, "test rule", line.strip())


@pytest.mark.parametrize(
    "name, expected",
    [
        ("app.py", "python"),
        ("APP.PY", "python"),
        ("index.js", "javascript"),
        ("server.mjs", "javascript"),
        ("view.tsx", "typescript"),
        ("notes.md", None),
        ("Makefile", None),
    ],
)
def test_language_for(name, expected):
    assert scan.language_for(Path(name)) == expected


def test_skips_dependency_and_cache_folders(tmp_path):
    write(tmp_path / "src" / "app.py")
    write(tmp_path / "node_modules" / "lib" / "index.js")
    write(tmp_path / ".venv" / "lib" / "site.py")
    write(tmp_path / ".git" / "hooks" / "hook.py")
    files = [p.relative_to(tmp_path).as_posix() for p in scan.iter_candidate_files(tmp_path)]
    assert files == ["src/app.py"]


def test_ignores_unknown_extensions(tmp_path):
    write(tmp_path / "README.md", "md5 everywhere")
    result = scan.scan_path(tmp_path, rules=[fake_rule])
    assert result.files_scanned == 0
    assert result.skipped == []


def test_skips_large_files(tmp_path, monkeypatch):
    monkeypatch.setattr(scan, "MAX_FILE_BYTES", 10)
    write(tmp_path / "big.js", "x" * 11)
    result = scan.scan_path(tmp_path, rules=[fake_rule])
    assert result.files_scanned == 0
    assert result.skipped[0]["path"] == "big.js"
    assert result.skipped[0]["reason"].startswith("too large")


def test_skips_binary_files(tmp_path):
    (tmp_path / "blob.py").write_bytes(b"FLAG\x00\x01\x02")
    result = scan.scan_path(tmp_path, rules=[fake_rule])
    assert result.findings == []
    assert result.skipped == [{"path": "blob.py", "reason": "binary"}]


def test_invalid_utf8_does_not_crash(tmp_path):
    (tmp_path / "latin.py").write_bytes(b"# caf\xe9\nFLAG = 1\n")
    result = scan.scan_path(tmp_path, rules=[fake_rule])
    assert result.files_scanned == 1
    assert [f.line for f in result.findings] == [2]


def test_does_not_follow_symlinks(tmp_path):
    outside = write(tmp_path / "outside" / "secret.py", "FLAG\n")
    project = tmp_path / "project"
    write(project / "app.py")
    try:
        os.symlink(outside, project / "link.py")
        os.symlink(outside.parent, project / "linkdir", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available here")
    result = scan.scan_path(project, rules=[fake_rule])
    assert result.files_scanned == 1
    assert result.findings == []


def test_single_file_root(tmp_path):
    target = write(tmp_path / "one.py", "ok\nFLAG\n")
    result = scan.scan_path(target, rules=[fake_rule])
    assert [(f.path, f.line) for f in result.findings] == [("one.py", 2)]


def test_missing_path_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        scan.scan_path(tmp_path / "nope")


def test_findings_are_sorted(tmp_path):
    write(tmp_path / "b.py", "FLAG\n")
    write(tmp_path / "a.py", "ok\nFLAG\nFLAG\n")
    result = scan.scan_path(tmp_path, rules=[fake_rule])
    assert [(f.path, f.line) for f in result.findings] == [("a.py", 2), ("a.py", 3), ("b.py", 1)]


def test_paths_use_forward_slashes(tmp_path):
    write(tmp_path / "pkg" / "sub" / "mod.py", "FLAG\n")
    result = scan.scan_path(tmp_path, rules=[fake_rule])
    assert result.findings[0].path == "pkg/sub/mod.py"


def test_json_report_shape(tmp_path):
    write(tmp_path / "a.py", "FLAG\n")
    report = json.loads(scan.to_json(scan.scan_path(tmp_path, rules=[fake_rule])))
    assert report["tool"] == "keysmith"
    assert report["version"] == scan.VERSION
    assert report["files_scanned"] == 1
    assert report["findings"][0] == {
        "rule": "KS000",
        "severity": "low",
        "path": "a.py",
        "line": 1,
        "message": "test rule",
        "snippet": "FLAG",
    }
    assert str(tmp_path) not in scan.to_json(scan.scan_path(tmp_path, rules=[fake_rule]))


def test_text_report_summary(tmp_path):
    write(tmp_path / "a.py", "FLAG\n")
    text = scan.to_text(scan.scan_path(tmp_path, rules=[fake_rule]))
    assert "a.py:1: [low] KS000 test rule" in text
    assert text.endswith("1 files scanned, 1 finding")


def test_main_exit_codes(tmp_path, monkeypatch, capsys):
    write(tmp_path / "clean.py", "ok\n")
    assert scan.main([str(tmp_path)]) == 0
    capsys.readouterr()

    write(tmp_path / "dirty.py", "FLAG\n")
    monkeypatch.setattr(scan, "RULES", [fake_rule])
    assert scan.main([str(tmp_path), "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["path"] == "dirty.py"

    assert scan.main([str(tmp_path / "missing")]) == 2
    assert "no such file or folder" in capsys.readouterr().err


def test_script_uses_only_the_standard_library():
    tree = ast.parse(Path(scan.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    third_party = {name for name in imported if name not in sys.stdlib_module_names}
    assert third_party == set()


def test_script_stays_under_agensi_size_guideline():
    assert Path(scan.__file__).stat().st_size < 20_000
