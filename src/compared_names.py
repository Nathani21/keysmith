"""Names whose value must be compared in constant time, for KS006."""

from words import name_parts

# token alone is too common (parsers, language models), so it needs one of these beside it.
TOKEN_KINDS = frozenset(
    "access admin api app auth authentication bearer bot confirmation cron csrf deploy github hub internal invite "
    "login magic master refresh reset secret security service session slack telegram unsubscribe verification verify "
    "webhook xsrf".split()
)
KEY_KINDS = frozenset(
    "activation admin api auth hmac internal license master secret service webhook".split()
)
# About a secret, or one of two versions of it: prev_token != next_token looks for a change.
NOT_THE_SECRET = frozenset(
    "alg algorithm arn bos class code confirm confirmed count current enum eos error expires expiry expiration field "
    "file fingerprint format generate has header idx index internals invalid is kind label last len length level "
    "method mode name new next old pad path placeholder prefix prev previous public ref repeat set source state "
    "status suffix type uri url username vars version volumes wrong".split()
)


def must_hide_timing(name: str, uses_hmac: bool) -> bool:
    """True for api_key, resetToken, WEBHOOK_SECRET and, in a file that makes HMACs, signature."""
    words = set(name_parts(name))
    if words & NOT_THE_SECRET:
        return False
    if words & {"secret", "apikey"} or "key" in words and words & KEY_KINDS:
        return True
    if "token" in words and (words & TOKEN_KINDS or name == "TOKEN"):
        return True
    if words & {"password", "passwd", "passphrase"}:  # password == ADMIN_PASSWORD, not password == confirmation
        return name.isupper()
    return uses_hmac and not name.isupper() and bool(words & {"signature", "sig", "hmac", "mac"})
