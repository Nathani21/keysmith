"""Names that hold a secret, and values that are one, for KS005."""

import re

from secret_lines import is_placeholder
from words import name_parts

PASSWORDS = frozenset({"password", "passwd", "passphrase", "passcode", "pwd", "pass"})
SECRETS = PASSWORDS | {"secret", "token", "apikey", "credential", "credentials"}
KEY_KINDS = frozenset("""
api secret private encryption encrypt signing sign jwt aes hmac auth master crypto cipher session access account
license fernet
""".split())
# About a secret, or public.
ABOUT_A_SECRET = frozenset("""
url uri endpoint host path file dir folder name names field header label text title message msg error err hint
help placeholder prompt description type kind format prefix suffix pattern regex regexp re rule id ids public
publishable pub site param params attr selector class cls event action env var scope algorithm alg algo hash
hashed digest length len size version status state mode input output button icon page route link template schema
chars charset alphabet separator sep delimiter start end begin eos bos pad unk mask special namespace invalid missing
wrong forgot reset expired fake dummy example
""".split())

def names_a_secret(name: str) -> bool:
    """True for DB_PASSWORD, apiKey, jwtSecret; false for tokenUrl, public_key, password_label."""
    parts = name_parts(name)
    if set(parts) & ABOUT_A_SECRET or "pass" in parts[:-1]:  # pass_through, but db_pass
        return False
    return bool(set(parts) & SECRETS or ("key" in parts and set(parts) & KEY_KINDS))


def is_secret_value(name: str, value: str) -> bool:
    """Is this text the secret itself, not a label, an address or an error code?"""
    if not 8 <= len(value) <= 500 or re.search(r"[\s\[\\]|://|^[/.#@]", value) or is_placeholder(value):
        return False
    words = set(name_parts(name))
    if re.search(r"[A-Za-z]", value) and re.search(r"\d", value):
        # oauth2_client.credentials is a name; keys are long and mixed
        return bool(words & PASSWORDS) or len(value) >= 16 and not re.fullmatch(r"[A-Za-z]+\d?(?:[._:-][A-Za-z]+\d?)*", value)
    # supersecretkey is a secret; access_token and invalidPassword are names
    plain = value.isalpha() and (value.islower() or value.isupper())
    return bool(plain and words & (PASSWORDS | {"secret"}) and value.lower() not in name.lower())


def is_real_default(value: str) -> bool:
    """The app would run with this default, so any real text counts."""
    return bool(re.search(r"\w", value)) and (len(value) < 4 or not is_placeholder(value))
