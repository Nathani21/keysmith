import re
from pathlib import Path

import scan

SKILL_DIR = Path(__file__).resolve().parent.parent / "skill"
SKILL_MD = SKILL_DIR / "SKILL.md"


def read_frontmatter():
    text = SKILL_MD.read_text(encoding="utf-8")
    assert text.startswith("---\n"), "SKILL.md must start with frontmatter"
    end = text.index("\n---\n", 4)
    fields = {}
    for line in text[4:end].splitlines():
        key, _, value = line.partition(":")
        fields[key.strip()] = value.strip()
    return fields, text[end + 5 :]


def test_frontmatter_has_name_and_description():
    fields, _ = read_frontmatter()
    assert fields["name"] == "keysmith"
    assert fields["description"]


def test_description_fits_skill_limits():
    fields, _ = read_frontmatter()
    description = fields["description"]
    assert len(description) <= 1024
    assert "<" not in description and ">" not in description


def test_referenced_script_exists():
    _, body = read_frontmatter()
    assert "scripts/scan.py" in body
    assert (SKILL_DIR / "scripts" / "scan.py").is_file()


def test_checklist_lists_every_planned_rule_once():
    _, body = read_frontmatter()
    rows = re.findall(r"^\| (KS\d{3}) \|", body, flags=re.MULTILINE)
    assert rows == [f"KS{n:03d}" for n in range(1, 11)]


def test_scanner_column_is_honest():
    """A rule may say "scanner" only once scan.py actually has rules."""
    _, body = read_frontmatter()
    claims_scanner = re.findall(r"\| scanner \|$", body, flags=re.MULTILINE)
    if not scan.RULES:
        assert claims_scanner == []


def test_exit_codes_match_the_scanner_docstring():
    _, body = read_frontmatter()
    for code in ("`0` finished with no findings", "`1` finished with findings", "`2` could not run"):
        assert code in body
    doc = scan.__doc__
    assert "0  scan finished, no findings" in doc
    assert "1  scan finished, findings reported" in doc
    assert "2  the scan could not run" in doc
