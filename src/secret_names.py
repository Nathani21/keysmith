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

# Functions that start with one of these use a secret that already exists: check_token, sendOtp.
USER_WORDS = frozenset(
    "add apply attach authenticate authorize cache check clear confirm consume copy count decode decrypt delete "
    "encode encrypt enter expire fetch find handle has hash hide inject invalidate is load log lookup mask match on "
    "parse process read redact refresh remove render replace request require resend revoke save scan select send set "
    "shift should show skip split store strip submit test tokenize track try update use validate verify with write".split()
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
    """True for function names such as generate_token, makeOtp, and for ones that name the result: reset_token, sessionId."""
    parts = name_parts(function)
    if not is_secret_name(function):
        return False
    names_the_result = parts[-1] in SECRET_WORDS | PASSWORD_WORDS | set(SECRET_PAIRS)
    return bool(MAKER_WORDS & set(parts)) or names_the_result and parts[0] not in USER_WORDS


def in_secret_context(targets: list, function: str) -> bool:
    """Is a value stored under one of these names, or made in this function, a secret?

    targets is empty when the value is returned or passed on without a name.
    """
    if any(is_secret_name(target) for target in targets):
        return True
    about_something_else = any(NOT_SECRET & set(name_parts(target)) for target in targets)
    return makes_a_secret(function) and not about_something_else
