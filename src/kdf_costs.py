"""How slow password hashing must be, for KS007. Values: OWASP Password Storage Cheat Sheet, read 28 Dec 2026."""

import re

LATER = " (OWASP); raise it, and rehash at the next login"
FIXED_SALT = "the salt is written in the code, so equal passwords give equal results; use 16 random bytes each time"
SHORT_SALT = "the salt has only {} random bytes; use 16"

PBKDF2_NEEDS = {"sha1": 1_400_000, "sha256": 600_000, "sha512": 220_000}
# (N, p) with r = 8
SCRYPT_NEEDS = ((2**17, 1), (2**16, 2), (2**15, 3), (2**14, 5), (2**13, 10))
# (KiB of memory, passes)
ARGON2_NEEDS = ((47104, 1), (19456, 2), (12288, 3), (9216, 4), (7168, 5))


def _severity(share: float) -> str:
    """How serious a cost is, from its share of the recommended work."""
    return "high" if share < 0.02 else "medium" if share < 0.19 else "low"


def pbkdf2_problem(iterations: int, hash_name: str) -> list:
    """[(severity, message)], or [] if the cost is fine. An unknown hash gets the lowest requirement.

    The name can be "SHA-256", sha256 or { name: "SHA-256" }.
    """
    known = re.sub(r"\W|_|name", "", hash_name.lower())
    known = {"sha": "sha1", "md5": "sha1", "sha384": "sha512"}.get(known, known)
    needed = PBKDF2_NEEDS.get(known, 220_000)
    if iterations >= needed:
        return []
    label = f"PBKDF2 with {known.upper()}" if known in PBKDF2_NEEDS else "PBKDF2"
    return [(_severity(iterations / needed), f"{label} runs {iterations:,} iterations and needs {needed:,}{LATER}")]


def scrypt_problem(n: int, r: int, p: int) -> list:
    """[(severity, message)], or [] if the cost is fine."""
    if any(n * r >= cost * 8 and p >= lanes for cost, lanes in SCRYPT_NEEDS):
        return []
    share = min(0.9, n * r * p / (2**14 * 8 * 5))
    return [(_severity(share), f"scrypt with N={n}, r={r}, p={p} is too cheap; it needs N=131072, r=8, p=1{LATER}")]


def bcrypt_problem(rounds: int) -> list:
    """[(severity, message)], or [] if the cost is fine. Each round doubles the work."""
    if rounds >= 10:
        return []
    return [(_severity(2.0 ** (max(rounds, 0) - 10)), f"bcrypt cost {rounds} is too low; it needs at least 10{LATER}")]


def argon2_problem(memory: int, passes: int) -> list:
    """[(severity, message)], or [] if the cost is fine. Memory is in KiB."""
    if any(memory >= kib and passes >= times for kib, times in ARGON2_NEEDS):
        return []
    message = f"Argon2 with {memory} KiB and {passes} passes is too cheap; it needs 19456 KiB and 2 passes{LATER}"
    return [(_severity(min(0.9, memory * passes / 35840)), message)]


def worst(problems: list) -> tuple:
    """One (severity, message) for a call with several problems."""
    problems = sorted(problems, key=lambda problem: ("high", "medium", "low").index(problem[0]))
    return problems[0][0], "; also, ".join(message for _, message in problems)
