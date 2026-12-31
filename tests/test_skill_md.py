import re
from pathlib import Path

import build
import scan_js
import scan_js_2
import scan_js_3
import scan_js_4
import scan_js_5
import scan_js_6
import scan_js_7
import scan_js_8
import scan_js_9
import scan_python
import scan_python_2
import scan_python_3
import scan_python_4
import scan_python_5
import scan_python_6
import scan_python_7
import scan_python_8
import scan_python_9
import scan_secrets

SCRIPTS = [
    scan_python, scan_python_2, scan_python_3, scan_python_4, scan_python_5, scan_python_6, scan_python_7, scan_python_8,
    scan_python_9, scan_js, scan_js_2, scan_js_3, scan_js_4, scan_js_5, scan_js_6, scan_js_7, scan_js_8, scan_js_9,
    scan_secrets,
]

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


def test_skill_md_names_exactly_the_built_scripts():
    _, body = read_frontmatter()
    named = set(re.findall(r"scripts/(scan_\w+\.py)", body))
    assert named == set(build.TARGETS)
    for script in named:
        assert (SKILL_DIR / "scripts" / script).is_file()


def test_checklist_lists_every_planned_rule_once():
    _, body = read_frontmatter()
    rows = re.findall(r"^\| (KS\d{3}) \|", body, flags=re.MULTILINE)
    assert rows == [f"KS{n:03d}" for n in range(1, 11)]


def scanner_column():
    _, body = read_frontmatter()
    return dict(re.findall(r"^\| (KS\d{3}) \|.*\| (scanner|manual) \|$", body, flags=re.MULTILINE))


def test_scanner_column_matches_registered_rules():
    """A row says "scanner" exactly when a shipped script has that rule."""
    marked = {rule_id for rule_id, value in scanner_column().items() if value == "scanner"}
    assert marked == {r.rule_id for script in SCRIPTS for r in script.RULES}


def test_every_scanner_rule_has_a_reference():
    for r in {r for script in SCRIPTS for r in script.RULES}:
        reference = SKILL_DIR / "references" / f"{r.rule_id}.md"
        assert reference.is_file(), reference
        text = reference.read_text(encoding="utf-8")
        assert "## What the scanner finds, and what it misses" in text
        assert "## Tests to add" in text


def test_exit_codes_match_the_scanner_docstring():
    _, body = read_frontmatter()
    for code in ("`0` finished with no findings", "`1` finished with findings", "`2` could not run"):
        assert code in body
    for script in SCRIPTS:
        doc = script.__doc__
        assert "0  scan finished, no findings" in doc
        assert "1  scan finished, findings reported" in doc
        assert "2  the scan could not run" in doc
