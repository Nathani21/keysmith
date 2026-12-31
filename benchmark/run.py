"""Score the shipped scanners on benchmark/app, a small shop with mistakes planted on purpose.

    python benchmark/run.py           print the score and write benchmark/RESULTS.md
    python benchmark/run.py --check   fail if RESULTS.md is out of date

A line with a planted mistake ends in a marker such as "BAD KS001". Every other line is meant to be fine,
so a finding there is a false alarm. The app is only read, never run.
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
APP = HERE / "app"
RESULTS = HERE / "RESULTS.md"
SCRIPTS = HERE.parent / "skill" / "scripts"
MARKER = re.compile(r"\s*(?:#|//) BAD((?: KS\d{3})+)\s*$")
NEAR = 2  # lines: a finding may point at another line of the same statement


def planted(app: Path = APP) -> dict:
    """{(rule, path, line): code} for every marker."""
    marks = {}
    for path in sorted(app.rglob("*")):
        if path.suffix not in (".py", ".js", ".ts"):
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            match = MARKER.search(line)
            for rule in match.group(1).split() if match else ():
                marks[rule, path.relative_to(app).as_posix(), number] = line[: match.start()].strip()
    return marks


def scan(app: Path = APP) -> dict:
    """{(rule, path, line): code} for everything the shipped scripts report."""
    findings = {}
    for script in sorted(SCRIPTS.glob("scan_*.py")):
        command = [sys.executable, "-I", str(script), str(app), "--format", "json"]
        done = subprocess.run(command, capture_output=True, encoding="utf-8")
        if done.returncode not in (0, 1):
            raise RuntimeError(f"{script.name}: {done.stderr.strip()}")
        report = json.loads(done.stdout)
        if report["skipped"]:
            raise RuntimeError(f"{script.name} skipped {report['skipped']}")
        for found in report["findings"]:
            findings[found["rule"], found["path"], found["line"]] = MARKER.sub("", found["snippet"]).strip()
    return findings


def compare(marks: dict, findings: dict) -> tuple:
    """(missed, false alarms). Each finding accounts for one planted mistake, the nearest one.

    A second finding next to a planted mistake is neither found nor a false alarm.
    """
    missed, unused = dict(marks), dict(findings)
    for step in sorted(range(-NEAR, NEAR + 1), key=abs):  # the same line first
        for rule, path, line in marks:
            place = rule, path, line + step
            if (rule, path, line) in missed and place in unused:
                del missed[rule, path, line], unused[place]
    near = {(rule, path, line + step) for rule, path, line in marks for step in range(-NEAR, NEAR + 1)}
    return missed, {place: code for place, code in unused.items() if place not in near}


def table(marks: dict, missed: dict, alarms: dict) -> str:
    rows = ["| Rule | Planted | Found | Missed | False alarms |", "|---|---|---|---|---|"]
    rules = sorted({place[0] for place in [*marks, *alarms]})
    for rule in [*rules, ""]:
        count = [sum(place[0] == rule or not rule for place in places) for places in (marks, missed, alarms)]
        rows.append(f"| {rule or '**All**'} | {count[0]} | {count[0] - count[1]} | {count[1]} | {count[2]} |")
    return "\n".join(rows)


def places(found: dict) -> str:
    lines = [f"- {rule} `{path}:{line}`: `{code}`" for (rule, path, line), code in sorted(found.items())]
    return "\n".join(lines) or "None."


def report() -> str:
    marks = planted()
    missed, alarms = compare(marks, scan())
    return f"""# Benchmark results

Written by `python benchmark/run.py`. Do not edit by hand.

{table(marks, missed, alarms)}

## Missed

{places(missed)}

## False alarms

{places(alarms)}
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if RESULTS.md is out of date")
    text = report()
    if parser.parse_args().check:
        if not RESULTS.exists() or RESULTS.read_text(encoding="utf-8") != text:
            print("benchmark/RESULTS.md is out of date: run python benchmark/run.py", file=sys.stderr)
            return 1
        print("benchmark/RESULTS.md is up to date")
        return 0
    RESULTS.write_text(text, encoding="utf-8", newline="\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
