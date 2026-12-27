"""Names that hold values an attacker must not be able to guess: tokens, codes, keys, salts."""

from names import PASSWORD_WORDS, is_password_name
from words import name_parts

SECRET_WORDS = frozenset(
    {"token", "secret", "otp", "totp", "passcode", "pin", "nonce", "salt", "iv",
     "csrf", "xsrf", "apikey", "sessionid", "sessid", "credential"}
)

# Words that are only secret together: api + key, reset + code, session + id.
SECRET_PAIRS = {
    "key": {"api", "private", "encryption", "signing", "session", "aes", "hmac", "access", "auth",
            "master", "license", "crypto", "cipher"},
    "code": {"verification", "verify", "reset", "auth", "access", "login", "confirm", "confirmation",
             "security", "recovery", "backup", "invite", "sms", "activation", "fa", "mfa"},
    "id": {"session"},
}

# A name with one of these is about a secret, not the secret itself (token_count,
# otp_delay), or a language-model token (next_token, mask_token).
NOT_SECRET = frozenset(
    {"count", "len", "length", "limit", "max", "min", "index", "idx", "size", "type", "name",
     "expiry", "expires", "ttl", "timeout", "delay", "jitter", "interval", "retry", "sleep", "wait",
     "position", "color", "colour", "x", "y", "num", "total", "price", "amount", "next", "mask",
     "masked", "pad", "vocab", "special", "embedding", "logits"}
)

# A function counts as making a secret only with one of these: generate_token does,
# render_token and TokenList do not.
MAKER_WORDS = frozenset(
    {"generate", "generator", "gen", "create", "make", "new", "get", "random", "build", "issue", "mint", "rand"}
)


def is_secret_name(identifier: str) -> bool:
    """True for reset_token, otpCode, api_key, new_password; false for token_count, sort_key."""
    parts = set(name_parts(identifier))
    if parts & NOT_SECRET:
        return False
    known = SECRET_WORDS | PASSWORD_WORDS | set(SECRET_PAIRS)
    parts = {part[:-1] if part[:-1] in known and part.endswith("s") else part for part in parts}
    if parts & SECRET_WORDS or is_password_name("_".join(parts)):
        return True
    return any(word in parts and parts & partners for word, partners in SECRET_PAIRS.items())


def makes_a_secret(function: str) -> bool:
    """True for function names such as generate_token, makeOtp, createSessionId."""
    return is_secret_name(function) and bool(MAKER_WORDS & set(name_parts(function)))


def in_secret_context(targets: list, function: str) -> bool:
    """Is a value stored under one of these names, or made in this function, a secret?

    targets is empty when the value is returned or passed on without a name.
    """
    if any(is_secret_name(target) for target in targets):
        return True
    about_something_else = any(NOT_SECRET & set(name_parts(target)) for target in targets)
    return makes_a_secret(function) and not about_something_else
