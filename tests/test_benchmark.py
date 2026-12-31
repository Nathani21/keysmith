"""The benchmark: its score is up to date, and the scanners report nothing by mistake on it."""

import sys

import pytest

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


def _lines(*numbers):
    return {("KS009", "a.js", number): "x" for number in numbers}


@pytest.mark.parametrize(
    "marks, findings, missed, alarms",
    [
        ([5], [7], [], []),
        ([5], [8], [5], [8]),
        ([2, 4], [3, 5], [], []),  # 3 belongs to 2, so that 5 is left for 4
        ([5], [5, 6], [], [6]),  # a finding on the safe line next to it
        ([5, 6], [5], [6], []),
    ],
)
def test_findings_are_matched_one_to_one(marks, findings, missed, alarms):
    assert run.compare(_lines(*marks), _lines(*findings)) == (_lines(*missed), _lines(*alarms))


def test_a_missed_mistake_is_listed(tmp_path):
    (tmp_path / "a.py").write_text("b = strange(password)  # BAD KS001\n", encoding="utf-8")
    missed, alarms = run.compare(run.planted(tmp_path), run.scan(tmp_path))
    assert missed == {("KS001", "a.py", 1): "b = strange(password)"} and alarms == {}
