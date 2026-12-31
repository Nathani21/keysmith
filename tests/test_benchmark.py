"""The benchmark: its score is up to date, and the scanners report nothing by mistake on it."""

import sys

from benchmark import run


def test_results_file_is_up_to_date(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["run.py", "--check"])
    assert run.main() == 0, capsys.readouterr().err


def test_there_are_no_false_alarms():
    assert run.compare(run.planted(), run.scan())[1] == {}


def test_every_rule_is_planted_in_both_languages():
    marks = {(rule, path.endswith(".py")) for rule, path, _ in run.planted()}
    assert marks == {(f"KS{number:03}", python) for number in range(1, 11) for python in (True, False)}


def test_score_counts_found_missed_and_false_alarms(tmp_path):
    (tmp_path / "a.py").write_text(
        "import hashlib\n"
        "a = hashlib.md5(password)  # BAD KS001\n"
        "b = strange(password)  # BAD KS001\n" + "\n" * 5 + "c = hashlib.md5(password)\n",
        encoding="utf-8",
    )
    marks, findings = run.planted(tmp_path), run.scan(tmp_path)
    assert sorted(marks) == [("KS001", "a.py", 2), ("KS001", "a.py", 3)]
    missed, alarms = run.compare(marks, findings)
    assert sorted(alarms) == [("KS001", "a.py", 9)]
    assert sorted(missed) == [("KS001", "a.py", 3)], "one finding must not cover two mistakes"


def test_a_finding_on_the_next_line_counts():
    marks, findings = {("KS009", "a.js", 5): "x"}, {("KS009", "a.js", 7): "x", ("KS009", "a.js", 8): "x"}
    assert run.compare(marks, findings) == ({}, {("KS009", "a.js", 8): "x"})


def test_a_missed_mistake_is_listed(tmp_path):
    (tmp_path / "a.py").write_text("b = strange(password)  # BAD KS001\n", encoding="utf-8")
    missed, alarms = run.compare(run.planted(tmp_path), run.scan(tmp_path))
    assert missed == {("KS001", "a.py", 1): "b = strange(password)"} and alarms == {}
