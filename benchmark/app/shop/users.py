"""Accounts: sign up, sign in, change password."""

import hashlib
import hmac
import os
import secrets

import bcrypt
from werkzeug.security import check_password_hash, generate_password_hash

from shop import config


def sign_up_old(db, email, password):
    digest = hashlib.md5(password.encode()).hexdigest()  # BAD KS001
    db.execute("INSERT INTO users (email, hash) VALUES (?, ?)", (email, digest))


def hash_with_salt(password, salt):
    return hashlib.sha256((salt + password).encode()).hexdigest()  # BAD KS001


def sign_in_old(db, email, password):
    user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    candidate = hash_with_salt(password, user["salt"])
    return candidate == user["password_hash"]  # BAD KS006


def set_pin(user, pin):
    h = hashlib.new("sha1")  # BAD KS001
    h.update(pin.encode())
    user.pin_hash = h.hexdigest()


def derive(password):
    salt = os.urandom(16)
    return salt, hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 10_000)  # BAD KS007


def derive_with_app_salt(password):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), b"corner-shop", 600_000)  # BAD KS007


def derive_from_settings(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, config.KDF_ROUNDS)  # BAD KS007


def hash_fast(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=6))  # BAD KS007


def scrypt_small(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=1024, r=8, p=1)  # BAD KS007


# --- the new way, which is fine ---


def sign_up(db, email, password):
    db.execute("INSERT INTO users (email, hash) VALUES (?, ?)", (email, generate_password_hash(password)))


def sign_in(user, password):
    return check_password_hash(user["hash"], password)


def hash_password(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt())


def derive_well(password, salt=None):
    salt = salt or os.urandom(16)
    return salt, hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)


def scrypt_well(password):
    salt = secrets.token_bytes(16)
    return salt, hashlib.scrypt(password.encode(), salt=salt, n=2**17, r=8, p=1, maxmem=2**28)


def same_hash(stored_hash, given_hash):
    return hmac.compare_digest(stored_hash, given_hash)


def gravatar(email):
    return "https://gravatar.invalid/" + hashlib.md5(email.strip().lower().encode()).hexdigest()


def confirm(password, password_again):
    if password != password_again:
        raise ValueError("the passwords are different")
    if password == "":
        raise ValueError("the password is empty")
