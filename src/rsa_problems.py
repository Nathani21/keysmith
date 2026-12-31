"""What KS010 says, for every language."""

SHORT_KEY = "a {}-bit key is too short, and an attacker may be able to work out the private key; use 3072 bits (2048 at least)"
OLD_PADDING = "PKCS#1 v1.5 padding can let an attacker decrypt messages by watching how errors differ; use OAEP with SHA-256"
NO_PADDING = "RSA without padding does not protect the message; use OAEP with SHA-256"
OLD_SIGNATURE = "SHA-1 and MD5 collisions let an attacker reuse a signature on another document; use SHA-256"


def key_problem(bits: int) -> list:
    """[(severity, message)] for an RSA, DSA or Diffie-Hellman key of this many bits; None means unknown."""
    if not bits or bits >= 2048:
        return []
    return [("high" if bits <= 1024 else "medium", SHORT_KEY.format(bits))]
