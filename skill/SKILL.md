---
name: keysmith
description: Audits a codebase for cryptography mistakes (weak password hashing, insecure randomness, ECB mode and broken ciphers, reused IVs, hardcoded keys, timing-unsafe comparisons, weak KDF settings, disabled TLS verification, JWT misuse, weak RSA), explains each one and fixes it with a regression test. Use when asked to audit, review or fix encryption, hashing, passwords, tokens, keys or secrets in Python, JavaScript or TypeScript code.
---

# keysmith

Find the cryptography mistakes in a project, prove each one by reading the code, then fix them one at a time with a test, without breaking data that already exists.

## Requirements

- **Python 3** on the machine where the agent runs. The scanner uses only the standard library, so there is nothing to install.
- Read access to the project. Write access is needed only for the fix step, and only after the user approves.

## Ground rules

- **The code stays on this machine.** Never paste the user's code or secrets into a web search or any other service.
- **Scanner hits are leads, not verdicts.** Read the code around every hit before reporting it.
- **Never repeat a secret.** Refer to a found key or password by file and line, masked to its first 4 characters.
- **Change nothing until the user approves the fix plan.**
- **Say exactly what was checked.** "No findings" means none of the patterns below were found in the files scanned. It never means "secure".

## Workflow

1. **Scope.** Ask which folder to audit (default: the project root) and whether you may run the test suite. List the languages present. The scanner reads Python, JavaScript and TypeScript; for any other language, do the manual review only and tell the user so.

2. **Scan.** Run the scanner on the folder:

   ```
   python scripts/scan.py <folder> --format json
   ```

   If this skill's files are not on disk (some marketplaces deliver scripts inline), write `scripts/scan.py` to a temporary file, run it from there, then delete it.

   Exit codes: `0` finished with no findings, `1` finished with findings, `2` could not run (read the message on stderr). Note the `skipped` list: files over 1 MB, binary files, dependency folders (`node_modules`, virtual environments, `vendor`, build output) and symbolic links are not scanned. Say so in the report.

3. **Manual review.** The scanner does not cover every mistake yet (see the **Scanner** column below). For every row marked *manual*, search the code yourself. Useful starting points:
   - Python: `hashlib`, `hmac`, `secrets`, `random`, `cryptography`, `Crypto`/`Cryptodome`, `jwt`, `ssl`, `verify=`
   - JavaScript/TypeScript: `crypto`, `createCipheriv`, `createHash`, `Math.random`, `jsonwebtoken`, `jose`, `bcrypt`, `rejectUnauthorized`, `NODE_TLS_REJECT_UNAUTHORIZED`

   Also flag anything home-made: XOR "encryption", custom ciphers, or Base64 described as encryption.

4. **Confirm.** For each lead, read enough of the surrounding code to decide: *confirmed*, *false positive* (give the reason) or *needs information* (ask the user). A weak hash used as a cache key is not a password-hashing bug; the same hash on a password is.

5. **Report.** Write `KEYSMITH_REPORT.md` in the project root with:
   - a summary: files scanned, files skipped, findings by severity
   - one row per confirmed finding: ID, severity, `file:line`, what is wrong, one concrete way an attacker uses it, the proposed fix
   - the false positives you dismissed, with reasons
   - what was not checked

   Then show the user the summary and ask which findings to fix.

6. **Fix (after approval).** One finding at a time:
   - make the smallest change that removes the weakness, using the project's existing libraries when they are sound
   - add a regression test that fails on the old code and passes on the new
   - run the tests and report the result honestly, including anything you could not run
   - if a fix needs a new dependency (for example `argon2-cffi`), name it and ask before adding it

7. **Protect existing data.** If data was already produced with the weak scheme (stored password hashes, encrypted records, issued tokens, leaked keys), do not silently break it. Write a migration plan in the report, for example: verify the old hash at the user's next login and rehash with Argon2id; re-encrypt records in the background; rotate a leaked key and revoke what it signed.

8. **Re-scan and close.** Run the scanner again, update each finding's status in `KEYSMITH_REPORT.md` (fixed, accepted risk, open) and summarise for the user.

## Checklist

| ID | Mistake | Look for | Safe replacement | Scanner |
|---|---|---|---|---|
| KS001 | Weak password hashing | MD5, SHA-1 or a single fast SHA-2 hash of a password, with or without salt | Argon2id, scrypt or bcrypt | manual |
| KS002 | Insecure randomness for secrets | `random` module or `Math.random()` making tokens, OTPs, salts, keys or reset links | `secrets` (Python); `crypto.randomBytes`, `crypto.randomUUID`, `crypto.getRandomValues` (JS) | manual |
| KS003 | ECB mode and broken ciphers | AES in ECB mode; DES, 3DES, RC4, Blowfish | AES-GCM or ChaCha20-Poly1305 | manual |
| KS004 | Static or reused IV/nonce | constant, all-zero or key-derived IVs; one nonce reused with the same key | a fresh random nonce per message, stored next to the ciphertext | manual |
| KS005 | Hardcoded keys and secrets | keys, API secrets or passwords written in source code | environment variables or a secret manager, **and** rotate the exposed key | manual |
| KS006 | Timing-unsafe comparison | `==` or `===` on HMACs, tokens, signatures or hashes | `hmac.compare_digest` (Python); `crypto.timingSafeEqual` (Node) | manual |
| KS007 | Weak key-derivation settings | PBKDF2 with low iteration counts, short or fixed salts, low scrypt cost | the current values in the OWASP Password Storage Cheat Sheet; random salt of 16+ bytes | manual |
| KS008 | TLS verification disabled | `verify=False`, `CERT_NONE`, `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0` | keep verification on; trust an internal CA through a CA bundle | manual |
| KS009 | JWT misuse | `alg: none` accepted, decoding without verifying, algorithms not pinned, short HMAC secrets | verify with a pinned algorithm list and a strong secret or an asymmetric key | manual |
| KS010 | Weak RSA | keys under 2048 bits; PKCS#1 v1.5 padding for encryption | 3072-bit keys (2048 at minimum); OAEP for encryption, PSS for signatures | manual |

## Severity

- **critical:** exploitable now and exposes secrets or many accounts (a live key in source, JWTs accepted without verification)
- **high:** a realistic attack with modest effort (MD5 password hashes, predictable reset tokens, TLS verification off)
- **medium:** weakens protection but needs extra conditions (ECB on short data, low PBKDF2 iterations)
- **low:** hardening or hygiene (2048-bit RSA where 3072 is easy)

Adjust severity to the context you read: the same mistake in dead test code is lower than in a login route.
