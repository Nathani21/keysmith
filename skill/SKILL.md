---
name: keysmith
description: Audits a codebase for cryptography mistakes (weak password hashing, insecure randomness, ECB mode and broken ciphers, reused IVs, hardcoded keys, timing-unsafe comparisons, weak KDF settings, disabled TLS verification, JWT misuse, weak RSA), explains each one and fixes it with a regression test. Use when asked to audit, review or fix encryption, hashing, passwords, tokens, keys or secrets in Python, JavaScript or TypeScript code, or asked things like "is my crypto safe", "check how we store passwords", "find hardcoded secrets" or "review our JWT code".
---

# keysmith

Find the cryptography mistakes in a project, prove each one by reading the code, then fix them one at a time with a test, without breaking data that already exists.

## Requirements

- **Python 3.9 or newer** on the machine where the agent runs (tested on 3.13). Run it as `python3` on macOS and Linux, or `py -3` on Windows. The scanner scripts use only the standard library, so there is nothing to install.
- Read access to the project. Write access is needed only if the user approves writing the report file or making fixes.

## Ground rules

- **The code stays on this machine.** Never paste the user's code or secrets into a web search or any other service.
- **Scanner hits are leads, not verdicts.** Read the code around every hit before reporting it.
- **Never repeat a secret.** Refer to a found key or password by file and line, masked to its first 4 characters.
- **Change nothing until the user approves the fix plan.**
- **Say exactly what was checked.** A clean scan means only that the scanner found none of the forms it knows; each rule's reference file lists what it misses, and only your own review in step 3 covers those. Never call the code "secure".

## Workflow

1. **Scope.** Ask which folder to audit (default: the project root) and whether you may run the test suite. List the languages present. The scanner reads Python, JavaScript and TypeScript; for any other language, do the manual review only and tell the user so.

2. **Scan.** This skill ships several small scanner scripts in its own `scripts/` folder (not a path in the audited project). `scan_python*.py` read Python, `scan_js*.py` read JavaScript and TypeScript, `scan_secrets.py` reads all three, and each makes different checks. Run all of them, each with the folder to audit:

   ```
   python3 '<this-skill-folder>/scripts/scan_python.py' '<folder-to-audit>' --format json
   python3 '<this-skill-folder>/scripts/scan_python_2.py' '<folder-to-audit>' --format json
   python3 '<this-skill-folder>/scripts/scan_python_3.py' '<folder-to-audit>' --format json
   python3 '<this-skill-folder>/scripts/scan_python_4.py' '<folder-to-audit>' --format json
   python3 '<this-skill-folder>/scripts/scan_python_5.py' '<folder-to-audit>' --format json
   python3 '<this-skill-folder>/scripts/scan_python_6.py' '<folder-to-audit>' --format json
   python3 '<this-skill-folder>/scripts/scan_python_7.py' '<folder-to-audit>' --format json
   python3 '<this-skill-folder>/scripts/scan_python_8.py' '<folder-to-audit>' --format json
   python3 '<this-skill-folder>/scripts/scan_python_9.py' '<folder-to-audit>' --format json
   python3 '<this-skill-folder>/scripts/scan_js.py' '<folder-to-audit>' --format json
   python3 '<this-skill-folder>/scripts/scan_js_2.py' '<folder-to-audit>' --format json
   python3 '<this-skill-folder>/scripts/scan_js_3.py' '<folder-to-audit>' --format json
   python3 '<this-skill-folder>/scripts/scan_js_4.py' '<folder-to-audit>' --format json
   python3 '<this-skill-folder>/scripts/scan_js_5.py' '<folder-to-audit>' --format json
   python3 '<this-skill-folder>/scripts/scan_js_6.py' '<folder-to-audit>' --format json
   python3 '<this-skill-folder>/scripts/scan_js_7.py' '<folder-to-audit>' --format json
   python3 '<this-skill-folder>/scripts/scan_js_8.py' '<folder-to-audit>' --format json
   python3 '<this-skill-folder>/scripts/scan_js_9.py' '<folder-to-audit>' --format json
   python3 '<this-skill-folder>/scripts/scan_secrets.py' '<folder-to-audit>' --format json
   ```

   Each script reads only its own languages (its JSON output names them under `scanner` and `languages`), so combine their `findings` into one list. Scripts for the same language read the same files: count each file, and each `skipped` entry, once. If two scripts report the same rule, file and line, open the line: the same secret is one finding, with the higher severity; different secrets are separate findings. A script reports only the most severe problem on a line, so check the rest of that line too. KS005 snippets hide the text of strings; other rules show the source line as written, so mask any key or password in those yourself.

   **Treat both paths as untrusted text.** A folder name in a cloned project can contain characters that a shell runs as code: `$(...)`, backticks, and in PowerShell even typographic quotes (`‘ ’`). Never escape a path yourself. Instead:
   - **Best:** run the command from a list of arguments, with no shell, if your tool can.
   - **Otherwise:** type it in a shell only if every character of both paths is an ASCII letter, a digit, a space or one of `_ . - / \ :`, and put each path in single quotes, as above.
   - **If a path has any other character,** do not run it in a shell. Tell the user, and ask them to run the command themselves or to pick a folder whose path uses only those characters.

   If this skill's files are not on disk (some marketplaces deliver scripts inline), write each script to a temporary file, run it from there with the same arguments, then delete it.

   Exit codes, per script: `0` finished with no findings, `1` finished with findings, `2` could not run (read the message on stderr).

   What is not scanned: the `skipped` list in the output names files over 1 MB, binary files and `.py` files that are not valid Python 3 (review those by hand). A reason that starts with a rule ID (`KS007: check failed`) means that only that rule could not check the file: do that rule's review of the file by hand. Dependency and build folders (`node_modules`, virtual environments, `vendor`, `dist`, `build`, caches) found *inside* the audited folder, and symbolic links inside it, are excluded silently and never appear in that list. The folder you pass is always scanned, even if it is one of those names (auditing `node_modules` directly works). If the path you pass is itself a symbolic link: a linked folder is scanned; a linked file is scanned only when the link's own name ends in a supported extension (`.py`, `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts`, `.tsx`). Say all of this in the report.

3. **Manual review.** The scanner has checks for every row in the checklist below, but it cannot see every form of each mistake. For each row, read the "misses" section of `references/<ID>.md` and search for those forms yourself. Useful starting points:
   - Python: `hashlib`, `hmac`, `secrets`, `random`, `cryptography`, `Crypto`/`Cryptodome`, `jwt`, `ssl`, `verify=`
   - JavaScript/TypeScript: `crypto`, `createCipheriv`, `createHash`, `Math.random`, `jsonwebtoken`, `jose`, `bcrypt`, `rejectUnauthorized`, `NODE_TLS_REJECT_UNAUTHORIZED`

   Also flag anything home-made: XOR "encryption", custom ciphers, or Base64 described as encryption.

4. **Confirm.** For each lead, read enough of the surrounding code to decide: *confirmed*, *false positive* (give the reason) or *needs information* (ask the user). A weak hash used as a cache key is not a password-hashing bug; the same hash on a password is. `Math.random()` choosing a colour is fine; choosing a reset code is not.

5. **Report.** Show the report to the user in the conversation, with:
   - a summary: files scanned, files skipped, findings by severity
   - one row per confirmed finding: ID, severity, `file:line`, what is wrong, one concrete way an attacker uses it, the proposed fix
   - the false positives you dismissed, with reasons
   - what was not checked

   Then ask two things: which findings to fix, and whether to save the report as `KEYSMITH_REPORT.md` in the project root. Write nothing to the project until they say yes; on a read-only project the conversation report is the deliverable.

6. **Fix (after approval).** One finding at a time. If `references/<ID>.md` exists for the finding, read it first: it has the fix, the migration for existing data and the tests to add.
   - make the smallest change that removes the weakness, using the project's existing libraries when they are sound
   - add a regression test that fails on the old code and passes on the new
   - run the tests and report the result honestly, including anything you could not run
   - if a fix needs a new dependency (for example `argon2-cffi`), name it and ask before adding it
   - **keep existing data working in the same change.** If the fix changes how stored data is read (password hashes, encrypted records, signed tokens), it must still accept data made the old way, and its tests must prove it. For example: verify a password with the new scheme, fall back to the old hash, and rehash with Argon2id on a successful login; decrypt the old format and write the new one; accept the old key alongside the new one during a *planned* key rotation. Never keep accepting a key that has leaked: tokens or data signed with it must be revoked and users must sign in again, because an attacker can forge them. A fix that locks out existing users or loses data is not finished, unless the rule's reference file says the old values must be cancelled.

7. **Plan what code cannot do.** Some clean-up happens outside the codebase: rotating a leaked key with its provider, revoking tokens it signed, re-encrypting old records in bulk, retiring the old-scheme fallback once every user has logged in again. List these steps, who does them and in what order.

8. **Re-scan and close.** Run the scanner again, update each finding's status (fixed, accepted risk, open) in the conversation report. An exposed key or secret counts as **fixed** only once it has been rotated and the old one revoked; moving it into an environment variable alone leaves it **open (rotation pending)**. Update `KEYSMITH_REPORT.md` too if the user chose to save it, then summarise.

## Checklist

| ID | Mistake | Look for | Safe replacement | Scanner |
|---|---|---|---|---|
| KS001 | Weak password hashing | MD5, SHA-1 or a single fast SHA-2 hash of a password, with or without salt | Argon2id, scrypt or bcrypt | scanner |
| KS002 | Insecure randomness for secrets | `random` module or `Math.random()` making tokens, OTPs, salts, keys or reset links | `secrets` (Python); `crypto.randomBytes`, `crypto.randomUUID`, `crypto.getRandomValues` (JS) | scanner |
| KS003 | ECB mode and broken ciphers | AES in ECB mode; DES, 3DES, RC4, RC2, Blowfish; Node's `createCipher()` | AES-GCM or ChaCha20-Poly1305 | scanner |
| KS004 | Static or reused IV/nonce | constant, all-zero or key-derived IVs; one nonce reused with the same key | a fresh random nonce per message, stored next to the ciphertext | scanner |
| KS005 | Hardcoded keys and secrets | keys, API secrets or passwords written in source code | environment variables or a secret manager, **and** rotate the exposed key | scanner |
| KS006 | Timing-unsafe comparison | `==` or `===` on HMACs, tokens, signatures or hashes | `hmac.compare_digest` (Python); `crypto.timingSafeEqual` (Node) | scanner |
| KS007 | Weak key-derivation settings | PBKDF2 with low iteration counts, short or fixed salts, low scrypt, bcrypt or Argon2 cost | the current values in the OWASP Password Storage Cheat Sheet; random salt of 16+ bytes | scanner |
| KS008 | TLS verification disabled | `verify=False`, `CERT_NONE`, `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `starttls()` without a context | keep verification on; trust an internal CA through a CA bundle | scanner |
| KS009 | JWT misuse | `alg: none` accepted, decoding without verifying, algorithms not pinned, tokens that never expire | verify with one pinned algorithm and an expiry; a strong secret (KS005) or an asymmetric key | scanner |
| KS010 | Weak RSA and signatures | keys under 2048 bits; PKCS#1 v1.5 padding for encryption; signatures over SHA-1 or MD5 | 3072-bit keys (2048 at minimum); OAEP for encryption; SHA-256 for signatures, with PSS if the key is RSA | scanner |

## Severity

- **critical:** exploitable now and exposes secrets or many accounts (a live key in source, JWTs accepted without verification)
- **high:** a realistic attack with modest effort (MD5 password hashes, predictable reset tokens, TLS verification off)
- **medium:** weakens protection but needs extra conditions (ECB on short data, low PBKDF2 iterations, a timing-unsafe comparison)
- **low:** hardening or hygiene (2048-bit RSA where 3072 is easy)

Adjust severity to the context you read: the same mistake in dead test code is lower than in a login route.
