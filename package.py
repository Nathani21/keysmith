"""Build the zip that buyers get: dist/keysmith-<version>.zip, made from skill/.

    python package.py

It checks the skill first, and writes nothing if a check fails. The same files always give the same zip, on
any computer, so two builds can be compared by their SHA-256.
"""

import ast
import hashlib
import re
import sys
import zipfile
from pathlib import Path

import build

ROOT = Path(__file__).resolve().parent
SKILL = ROOT / "skill"
DIST = ROOT / "dist"
NAME = "keysmith"  # the one folder in the zip; it must match the name in SKILL.md

ALLOWED = re.compile(r"SKILL\.md|references/KS\d{3}\.md|scripts/scan_\w+\.py")
DESCRIPTION_LIMIT = 1024
OLDEST_PYTHON = (3, 9)
# Every host named in the skill. A new one has to be added here on purpose.
KNOWN_HOSTS = {"cheatsheetseries.owasp.org", "localhost"}
ADDRESS = re.compile(r"https?://([\w.-]+)")
ENCODED = re.compile(r"[A-Za-z0-9+/]{100,}={0,2}")  # looks like hidden code to a security scan
FIXED_TIME = (2026, 1, 1, 0, 0, 0)


def skill_files(skill: Path = SKILL) -> dict:
    """{path in the skill: bytes}, with Unix line endings. Python's own cache folders are left out."""
    files = {}
    for path in sorted(skill.rglob("*")):
        relative = path.relative_to(skill)
        if "__pycache__" in relative.parts:
            continue
        if path.is_symlink():
            files[relative.as_posix()] = None
        elif path.is_file():
            files[relative.as_posix()] = path.read_bytes().replace(b"\r\n", b"\n")
    return files


def frontmatter_problems(text: str) -> list:
    """Problems with the lines between the two --- of SKILL.md."""
    match = re.match(r"---\n(.*?)\n---\n(.*)", text, re.S)
    if not match:
        return ["SKILL.md: must start with --- and close it with ---"]
    lines = match.group(1).split("\n")
    fields = dict(line.split(": ", 1) for line in lines if ": " in line)
    problems = []
    if list(fields) != ["name", "description"] or len(lines) != 2:
        problems.append("SKILL.md: the frontmatter must have name and description, one line each, and nothing else")
    if fields.get("name") != NAME:
        problems.append(f"SKILL.md: name must be {NAME}")
    description = fields.get("description", "")
    if not 0 < len(description) <= DESCRIPTION_LIMIT:
        problems.append(f"SKILL.md: the description has {len(description)} characters, limit {DESCRIPTION_LIMIT}")
    if re.search(r": | #|[<>]|^[^A-Za-z]", description):
        problems.append("SKILL.md: the description has text that YAML or a store can misread")
    if not match.group(2).strip():
        problems.append("SKILL.md: no instructions after the frontmatter")
    return problems


def problems_in(files: dict) -> list:
    """Everything that would get the package rejected, or break it for a buyer."""
    problems, texts = [], {}
    for name, data in files.items():
        if not ALLOWED.fullmatch(name):
            problems.append(f"{name}: not a file that belongs in the package")
        elif data is None:
            problems.append(f"{name}: a symbolic link")
        else:
            try:
                texts[name] = data.decode("utf-8")
            except UnicodeDecodeError:
                problems.append(f"{name}: not UTF-8 text")
    problems += frontmatter_problems(texts.get("SKILL.md", ""))
    named = set(re.findall(r"scripts/scan_\w+\.py", texts.get("SKILL.md", "")))
    rules = set(re.findall(r"^\| (KS\d{3}) \|", texts.get("SKILL.md", ""), re.M))
    expected = {"SKILL.md"} | named | {f"references/{rule}.md" for rule in rules}
    problems += [f"{name}: named in SKILL.md but missing" for name in sorted(expected - set(files))]
    problems += [f"{name}: not named in SKILL.md" for name in sorted(set(texts) - expected)]
    for name, text in texts.items():
        problems += [f"{name}: {problem}" for problem in text_problems(name, text)]
    return problems


def text_problems(name: str, text: str) -> list:
    problems = []
    if not text.strip():
        problems.append("empty")
    if text.startswith("\ufeff"):
        problems.append("starts with a byte order mark")
    if ENCODED.search(text):
        problems.append("has a long encoded string")
    for host in sorted(set(ADDRESS.findall(text)) - KNOWN_HOSTS):
        problems.append(f"has an address that is not in KNOWN_HOSTS: {host}")
    for line in secret_lines(text):
        problems.append(f"line {line} has what looks like a real key")
    if name.endswith(".py"):
        if len(text.encode("utf-8")) > build.MAX_SCRIPT_BYTES:
            problems.append(f"over {build.MAX_SCRIPT_BYTES} bytes")
        try:
            ast.parse(text, feature_version=OLDEST_PYTHON)
        except SyntaxError as error:
            problems.append(f"not valid Python {'.'.join(map(str, OLDEST_PYTHON))}: {error.msg}")
    return problems


def secret_lines(text: str) -> list:
    """Lines that keysmith's own secret scanner would report."""
    sys.path.insert(0, str(SKILL / "scripts"))
    try:
        import scan_secrets
    finally:
        sys.path.pop(0)
    return [found.line for rule in scan_secrets.RULES for found in rule("file", "python", text)]


def write_zip(files: dict, target: Path) -> str:
    """Write the zip and return its SHA-256."""
    target.parent.mkdir(exist_ok=True)
    with zipfile.ZipFile(target, "w") as archive:
        for name, data in sorted(files.items()):
            entry = zipfile.ZipInfo(f"{NAME}/{name}", FIXED_TIME)
            entry.create_system = 3  # Unix, so that the next line works wherever this runs
            entry.external_attr = (0o100755 if name.endswith(".py") else 0o100644) << 16
            entry.compress_type = zipfile.ZIP_STORED  # compressed bytes differ between zlib versions
            archive.writestr(entry, data)
    return hashlib.sha256(target.read_bytes()).hexdigest()


def version() -> str:
    return re.search(r'^VERSION = "([\d.]+)"$', (ROOT / "src" / "core.py").read_text(encoding="utf-8"), re.M).group(1)


def main() -> int:
    if build.main(["--check"]):
        return 1
    files = skill_files()
    problems = problems_in(files)
    if problems:
        print("Nothing was written. Fix these first:", *problems, sep="\n  ", file=sys.stderr)
        return 1
    target = DIST / f"{NAME}-{version()}.zip"
    digest = write_zip(files, target)
    print(f"wrote dist/{target.name}: {len(files)} files, {target.stat().st_size:,} bytes")
    print(f"SHA-256 {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
