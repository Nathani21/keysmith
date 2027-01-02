"""The zip for the store: its layout, and what stops it from being built."""

import json
import subprocess
import sys
import zipfile

import pytest

import package


@pytest.fixture
def files():
    return package.skill_files()


@pytest.fixture
def unpacked(files, tmp_path):
    package.write_zip(files, tmp_path / "out" / "skill.zip")
    with zipfile.ZipFile(tmp_path / "out" / "skill.zip") as archive:
        archive.extractall(tmp_path / "installed")
    return tmp_path / "installed"


def test_the_skill_can_be_packaged(files):
    assert package.problems_in(files) == []


def test_zip_has_one_folder_with_the_skill_in_it(unpacked, files):
    assert [path.name for path in unpacked.iterdir()] == ["keysmith"]
    installed = {p.relative_to(unpacked / "keysmith").as_posix() for p in unpacked.rglob("*") if p.is_file()}
    assert installed == set(files)
    assert "SKILL.md" in installed and len([name for name in installed if name.startswith("references/")]) == 10


def test_every_installed_script_runs_as_a_buyer_runs_it(unpacked, tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("import hashlib\nh = hashlib.md5(password)\n", encoding="utf-8")
    found = []
    for script in sorted((unpacked / "keysmith" / "scripts").iterdir()):
        command = [sys.executable, str(script), str(project), "--format", "json"]
        done = subprocess.run(command, capture_output=True, encoding="utf-8")
        assert done.returncode in (0, 1), done.stderr
        found += json.loads(done.stdout)["findings"]
    assert [(finding["rule"], finding["line"]) for finding in found] == [("KS001", 2)]


def test_same_files_give_the_same_zip(files, tmp_path):
    windows = {name: data.replace(b"\n", b"\r\n") for name, data in files.items()}
    for name, data in windows.items():
        (tmp_path / "skill" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "skill" / name).write_bytes(data)
    again = package.skill_files(tmp_path / "skill")
    assert package.write_zip(files, tmp_path / "a.zip") == package.write_zip(again, tmp_path / "b.zip")


def test_cache_folders_are_left_out(tmp_path):
    (tmp_path / "scripts" / "__pycache__").mkdir(parents=True)
    (tmp_path / "scripts" / "__pycache__" / "scan_js.pyc").write_bytes(b"\x00")
    assert package.skill_files(tmp_path) == {}


@pytest.mark.parametrize(
    "name, data, problem",
    [
        ("README.md", b"hello", "README.md: not a file that belongs in the package"),
        ("scripts/tool.exe", b"MZ", "scripts/tool.exe: not a file that belongs in the package"),
        (".DS_Store", b"\x00", ".DS_Store: not a file that belongs in the package"),
        ("references/KS099.md", b"# extra", "references/KS099.md: not named in SKILL.md"),
        ("scripts/scan_js.py", None, "scripts/scan_js.py: a symbolic link"),
        ("references/KS001.md", b"\xff\xfe", "references/KS001.md: not UTF-8 text"),
        ("references/KS001.md", b" \n", "references/KS001.md: empty"),
        ("references/KS001.md", b"\xef\xbb\xbf# KS001", "references/KS001.md: starts with a byte order mark"),
        ("references/KS001.md", b"A" * 120, "references/KS001.md: has a long encoded string"),
        (
            "references/KS001.md",
            b"see https://evil.invalid/x",
            "references/KS001.md: has an address that is not in KNOWN_HOSTS: evil.invalid",
        ),
        (
            "references/KS001.md",
            b"key:\n" + b"AKIA" + b"QWERTYUIOPASDFGH",
            "references/KS001.md: line 2 has what looks like a real key",
        ),
        ("scripts/scan_js.py", b"#" * 20_001, "scripts/scan_js.py: over 20000 bytes"),
        ("scripts/scan_js.py", b"match x:\n    case 1: pass\n", "scripts/scan_js.py: not valid Python 3.9"),
    ],
)
def test_a_bad_file_stops_the_package(files, name, data, problem):
    assert any(found.startswith(problem) for found in package.problems_in({**files, name: data}))


@pytest.mark.parametrize("name", ["scripts/scan_js.py", "references/KS010.md", "SKILL.md"])
def test_a_missing_file_stops_the_package(files, name):
    del files[name]
    assert package.problems_in(files)


@pytest.mark.parametrize(
    "text",
    [
        "# no frontmatter\n",
        "\n---\nname: keysmith\ndescription: Good\n---\nbody\n",
        "---\nname: keysmith\n---\nbody\n",
        "---\nname: other\ndescription: Good\n---\nbody\n",
        "---\nname: keysmith\ndescription: Good\nhooks: x\n---\nbody\n",
        "---\nname: keysmith\ndescription: Good\n---\n",
        f"---\nname: keysmith\ndescription: {'a' * 1025}\n---\nbody\n",
        "---\nname: keysmith\ndescription: Two parts: YAML breaks here\n---\nbody\n",
    ],
)
def test_bad_frontmatter_is_reported(text):
    assert package.frontmatter_problems(text)


def test_nothing_is_written_when_a_check_fails(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(package, "DIST", tmp_path / "dist")
    monkeypatch.setattr(package, "problems_in", lambda files: ["SKILL.md: broken"])
    assert package.main() == 1
    assert "SKILL.md: broken" in capsys.readouterr().err
    assert not (tmp_path / "dist").exists()


def test_main_writes_the_zip_with_its_version(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(package, "DIST", tmp_path / "dist")
    assert package.main() == 0
    assert [path.name for path in (tmp_path / "dist").iterdir()] == [f"keysmith-{package.version()}.zip"]
    assert "SHA-256" in capsys.readouterr().out
